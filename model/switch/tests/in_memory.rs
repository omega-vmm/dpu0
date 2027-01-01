//! The exact table in the DPU OS's memory, as the driver keeps it there.

use std::collections::HashMap;

use super::super::wire::{ENTRY_BYTES, MemoryEntry, SET_BYTES, WAYS};
use super::frames::{FLOW, Flow};
use super::*;

const ZONE: u16 = 9;

impl Bench {
    /// With a table of `1 << log2` sets, and a rule for all from the uplink to
    /// go by their connections.
    fn with_memory(sizes: Sizes, log2: u16) -> Self {
        let mut b = Self::new(sizes);
        b.memory = vec![0; SET_BYTES << log2];
        b.done(&Command::UseMemory {
            sets_log2: log2,
            base: BASE,
        });
        let rule = b.from(0).with(key::CHAIN, &[0]);
        b.rule(
            0,
            rule,
            Action::Connection {
                zone: ZONE,
                chain: 1,
            },
        );
        b
    }

    fn flow(&self, i: u16) -> Match {
        self.of(ZONE, &Flow::number(i).value())
    }

    /// Where a match is in memory, or else a place for it in its set.
    fn place(&self, matches: &Match) -> Option<usize> {
        let sets = self.memory.len() / SET_BYTES;
        let first = matches.hash() as usize % sets * SET_BYTES;
        let at = |way| first + way * ENTRY_BYTES;
        let entry = |at| self.stored_at(at);
        let here = (0..WAYS)
            .map(at)
            .find(|&at| entry(at).is_some_and(|e| e.matches == *matches));
        here.or_else(|| (0..WAYS).map(at).find(|&at| entry(at).is_none()))
    }

    fn stored_at(&self, at: usize) -> Option<MemoryEntry> {
        let entry = self.memory[at..].first_chunk().unwrap();
        MemoryEntry::decode(entry, self.sizes.exact_bytes)
    }

    /// Writes an entry, its counts as they are if it is there, and zero if not.
    fn put(&mut self, matches: &Match, action: EntryAction) {
        let at = self.place(matches).expect("a place in its set");
        let counts = self.stored_at(at).map_or(Counts::default(), |e| e.counts);
        let entry = MemoryEntry {
            matches: matches.clone(),
            action,
            counts,
        };
        self.memory[at..at + ENTRY_BYTES].copy_from_slice(&entry.encode());
    }

    fn take_out(&mut self, matches: &Match) {
        let at = self.place(matches).unwrap();
        self.memory[at] = 0;
    }

    fn stored(&self, matches: &Match) -> (u64, u64) {
        let counts = self
            .stored_at(self.place(matches).unwrap())
            .expect("an entry")
            .counts;
        (counts.packets, counts.bytes)
    }

    fn release(&mut self, matches: &Match) {
        self.done(&Command::Release {
            matches: matches.clone(),
        });
    }
}

#[test]
fn an_entry_is_read_and_its_counts_written() {
    for sizes in configurations() {
        let mut b = Bench::with_memory(sizes, 4);
        assert!(b.switch.uses_memory());
        let (here, f) = (b.flow(3), Flow::number(3).frame(0));
        b.put(&here, entry_forward(&[2]));
        assert_eq!(b.send(0, &f), to(&[2], &f));
        assert_eq!(b.send(0, &f), to(&[2], &f));
        let other = Flow::number(4).frame(0);
        assert_eq!(b.send(0, &other), slow(0, &other), "one of no entry");
        let bytes = f.len() as u64;
        assert_eq!(b.stored(&here), (2, 2 * bytes));
        // Which is where the driver finds them.
        let read = b.counts(&Command::ReadMatch {
            matches: here.clone(),
        });
        assert_eq!(read, (u64::MAX, u64::MAX));
        b.release(&here);
        assert_eq!(b.send(0, &f), to(&[2], &f));
        assert_eq!(b.stored(&here), (3, 3 * bytes), "from what was there");

        // The other results: a drop, and another lookup.
        b.put(&here, EntryAction::Drop);
        b.release(&here);
        assert_eq!(b.send(0, &f), []);
        let state = b.any().with(key::CHAIN, &[1]).with(key::STATE, &[3]);
        b.rule(1, state, forward(&[1]));
        b.put(&here, EntryAction::Next { state: 3 });
        b.release(&here);
        assert_eq!(b.send(0, &f), to(&[1], &f));
        assert_eq!((b.stored(&here).0, b.rule_counts(1).0), (5, 1));
        b.take_out(&here);
        b.release(&here);
        assert_eq!(b.send(0, &f), slow(0, &f));
    }
}

/// The request itself, by hand: 9 and the flow's bytes have a CRC of which
/// these are the low bits, and a set is 256 bytes.
#[test]
fn a_read_is_of_a_whole_set_and_a_write_of_two_counts() {
    let mut b = Bench::with_memory(Sizes::default(), 4);
    b.slow = true;
    let set = u64::from(b.of(ZONE, &FLOW.value()).hash() & 0xf);
    let f = FLOW.frame(0);
    let out = b.switch.frame(0, f.clone());
    let [
        Output::Read {
            id,
            address,
            bytes: 256,
        },
    ] = out[..]
    else {
        panic!("{out:?}")
    };
    assert_eq!(address, BASE + 256 * set);
    let mut data = vec![0; 256];
    data[128..136].copy_from_slice(&[1, 0, 0, 0, 0, 0b1000, 9, 0]);
    data[136..149].copy_from_slice(&[17, 10, 0, 0, 2, 10, 0, 0, 1, 0x0f, 0xa0, 0, 53]);
    (data[176], data[184]) = (0xff, 1);
    let bytes = f.len() as u8 + 1;
    let counts = [0, 1, 0, 0, 0, 0, 0, 0, bytes, 0, 0, 0, 0, 0, 0, 0].to_vec();
    let write = Output::Write {
        address: address + 128 + 48,
        data: counts,
    };
    assert_eq!(
        b.switch.memory_read(id, Some(&data)),
        [to(&[3], &f), vec![write]].concat()
    );
    assert_eq!(b.switch.memory_read(id, Some(&data)), [], "answered once");
}

#[test]
fn commands_it_cannot_carry_out_are_refused() {
    for sizes in configurations() {
        let mut b = Bench::with_memory(sizes, 4);
        let start = |sets_log2, base| Command::UseMemory { sets_log2, base };
        let set = Command::SetEntry {
            matches: b.flow(1),
            action: EntryAction::Drop,
        };
        let release = Command::Release { matches: b.flow(1) };
        let read = Command::ReadMatch { matches: b.flow(1) };
        for command in [
            start(4, BASE),
            set.clone(),
            Command::DeleteEntry { index: 0 },
            Command::ReadEntry { index: 0 },
        ] {
            assert_eq!(b.command(&command), Reply::Refused, "{command:?}");
        }
        let cut = release.encode();
        assert_eq!(b.raw(&cut[..cut.len() - 1], 1), [1]);
        assert_eq!(b.raw(&read.encode(), 16), [1], "no room for the counts");

        b.switch.reset_tables();
        assert!(!b.switch.uses_memory());
        let most = u64::MAX << 12;
        for command in [release, read, start(23, BASE), start(4, BASE + 0x100)] {
            assert_eq!(b.command(&command), Reply::Refused, "{command:?}");
        }
        assert_eq!(b.raw(&start(4, BASE).encode()[..15], 1), [1]);
        b.done(&start(22, most));
        b.switch.reset_tables();
        let Reply::Place(index) = b.command(&set) else {
            panic!("a place")
        };
        b.done(&Command::DeleteEntry { index });
        assert_eq!(
            b.command(&start(4, BASE)),
            Reply::Refused,
            "after an entry of the chip's own"
        );
    }
}

/// Frames of other sets go ahead of one that waits; those of its own do not.
#[test]
fn a_frame_that_waits_holds_up_only_its_set() {
    let mut b = Bench::with_memory(Sizes::default(), 5);
    b.slow = true;
    let set = |b: &Bench, i| b.flow(i).hash() % 32;
    let other = (1..).find(|&i| set(&b, i) != set(&b, 0)).unwrap();
    for i in [0, other] {
        b.put(&b.flow(i), entry_forward(&[1]));
    }
    let [first, second] = [0, other].map(|i| Flow::number(i).frame(0));
    assert_eq!(b.send(0, &first), []);
    assert_eq!(b.send(0, &second), []);
    assert_eq!(b.send(0, &first), []);
    assert_eq!(b.reads.len(), 2, "one for both of the first's");
    let plain = super::frames::ethernet([2; 6], 0x88b5, &[0; 50]);
    assert_eq!(b.send(1, &plain), slow(1, &plain), "one of no entry");
    b.answer(1);
    assert_eq!(std::mem::take(&mut b.frames), to(&[1], &second));
    b.answer(0);
    assert_eq!(b.frames, [to(&[1], &first), to(&[1], &first)].concat());
    assert_eq!(b.stored(&b.flow(0)).0, 2);
}

/// A command comes after every frame before it, and before every one after.
#[test]
fn a_change_is_taken_by_every_frame_after_its_command() {
    let mut b = Bench::with_memory(Sizes::default(), 5);
    b.slow = true;
    let flow = b.flow(0);
    b.put(&flow, entry_forward(&[1]));
    let f = Flow::number(0).frame(0);
    assert_eq!(b.send(0, &f), []);
    // Read as it was, and changed before the read is answered.
    let (id, address, bytes) = b.reads.remove(0);
    let at = (address - BASE) as usize;
    let old = b.memory[at..at + bytes].to_vec();
    b.put(&flow, entry_forward(&[2]));
    let release = Command::Release {
        matches: flow.clone(),
    }
    .encode();
    assert_eq!(b.switch.command(release, 1), [], "it waits");
    assert_eq!(b.send(0, &f), [], "and so does this, behind it");
    assert!(b.reads.is_empty());
    let out = b.switch.memory_read(id, Some(&old));
    assert!(matches!(
        out[..],
        [
            Output::Forward { vports: 0b10, .. },
            Output::Write { .. },
            Output::Reply(_),
            Output::Read { .. }
        ]
    ));
    b.take(out);
    b.frames.clear();
    b.answer(0);
    assert_eq!(b.frames, to(&[2], &f));
    assert_eq!(b.stored(&flow).0, 2);
}

#[test]
fn a_set_that_cannot_be_read_sends_its_frames_to_the_slow_path() {
    for data in [None, Some(&[0; 255][..])] {
        let mut b = Bench::with_memory(Sizes::default(), 5);
        b.slow = true;
        let f = Flow::number(0).frame(0);
        assert_eq!(b.send(0, &f), []);
        let (id, ..) = b.reads[0];
        assert_eq!(b.switch.memory_read(id, data), slow(0, &f));
    }
}

/// What software wrote wrong is not taken past the vports and edits there are.
#[test]
fn an_entry_to_no_vport_there_is_goes_nowhere() {
    let mut b = Bench::with_memory(Sizes::default(), 4);
    let by = |vports, edit| EntryAction::Forward(Forward { vports, edit });
    let f = Flow::number(0).frame(0);
    b.put(&b.flow(0), by(0xf0, 0xffff));
    assert_eq!(b.send(0, &f), []);
    b.put(&b.flow(0), by(0xf4, 0xffff));
    assert_eq!(b.send(0, &f), to(&[2], &f));
}

#[test]
fn a_reset_lets_go_of_the_memory() {
    let mut b = Bench::with_memory(Sizes::default(), 5);
    b.slow = true;
    let f = Flow::number(0).frame(0);
    b.put(&b.flow(0), entry_forward(&[1]));
    b.send(0, &f);
    let (id, ..) = b.reads[0];
    assert_eq!(b.switch.command(vec![0, 1, 0, 0], 1), []);
    let g = Flow::number(1).frame(0);
    assert_eq!(b.send(0, &g), []);
    let went = [slow(0, &f), slow(0, &g)].concat();
    assert_eq!(
        b.switch.reset_tables(),
        went,
        "frames go on, by no rules, and commands do not"
    );
    assert_eq!(b.switch.memory_read(id, Some(&[0; 256])), []);

    let mut b = Bench::with_memory(Sizes::default(), 5);
    b.slow = true;
    b.send(0, &f);
    b.switch.reset();
    assert!(!b.switch.uses_memory());
    let (id, ..) = b.reads[0];
    assert_eq!(
        b.switch.memory_read(id, Some(&[0; 256])),
        [],
        "its frames are lost"
    );
    assert_eq!(b.send(0, &f), slow(0, &f));
}

/// Flows that share sets, their reads answered in any order, and entries
/// changed and taken out among them: each frame goes where its entry said when
/// it came, in order, and is counted once.
#[test]
fn random_frames_and_changes_keep_order_and_counts() {
    for seed in 1..60 {
        let sizes = configurations()[seed as usize % 2];
        let mut rng = Rng(seed);
        // Of four sets, of which each flow has a place.
        let mut b = Bench::with_memory(sizes, 2);
        b.slow = true;
        let mut flows = HashMap::<u16, (u8, u64)>::new();
        let mut i = 0;
        while flows.len() < 12 {
            if b.place(&b.flow(i))
                .is_some_and(|at| b.stored_at(at).is_none())
            {
                b.put(&b.flow(i), entry_forward(&[1]));
                flows.insert(i, (1, 0));
            }
            i += 1;
        }
        let all: Vec<u16> = flows.keys().copied().collect();
        // Each frame's flow and where it is to go, by number.
        let mut sent: Vec<(u16, Option<u8>)> = Vec::new();
        for _ in 0..400 {
            let i = all[rng.below(all.len())];
            let matches = b.flow(i);
            match rng.below(10) {
                0..=5 => {
                    let mut f = Flow::number(i).frame(0);
                    f.extend((sent.len() as u32).to_le_bytes());
                    let out = b.switch.frame(0, f);
                    b.take(out);
                    let entry = flows.get_mut(&i);
                    sent.push((i, entry.as_ref().map(|e| e.0)));
                    if let Some(entry) = entry {
                        entry.1 += 1;
                    }
                }
                6..=8 if !b.reads.is_empty() => b.answer(rng.below(b.reads.len())),
                9 => {
                    // As the driver does, which waits for its command. What
                    // comes before it is done may go by either.
                    while !b.reads.is_empty() {
                        b.answer(rng.below(b.reads.len()));
                    }
                    if flows.contains_key(&i) && rng.below(3) == 0 {
                        let bytes = Flow::number(i).frame(0).len() as u64 + 4;
                        let (_, n) = flows.remove(&i).unwrap();
                        assert_eq!(b.stored(&matches), (n, n * bytes), "seed {seed}");
                        b.take_out(&matches);
                    } else {
                        let vport = 1 + rng.below(3) as u8;
                        b.put(&matches, entry_forward(&[vport]));
                        flows.entry(i).or_default().0 = vport;
                    }
                    b.release(&matches);
                }
                _ => {}
            }
        }
        while !b.reads.is_empty() {
            b.answer(rng.below(b.reads.len()));
        }
        assert_eq!(b.frames.len(), sent.len(), "seed {seed}: none lost");
        let mut last = HashMap::new();
        for out in &b.frames {
            let (frame, went) = match out {
                Output::Forward { vports, frame } => (frame, Some(vports.trailing_zeros() as u8)),
                Output::PacketIn { frame, .. } => (frame, None),
                out => panic!("{out:?}"),
            };
            let number = u32::from_le_bytes(*frame.last_chunk().unwrap());
            let (flow, want) = sent[number as usize];
            assert_eq!(went, want, "seed {seed}: frame {number}");
            let before = last.insert(flow, number);
            assert!(
                before.is_none_or(|b| b < number),
                "seed {seed}: {flow}'s {number}"
            );
        }
        for (i, (_, n)) in flows {
            assert_eq!(b.stored(&b.flow(i)).0, n, "seed {seed}");
        }
    }
}

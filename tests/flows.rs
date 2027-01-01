//! The exact table in the DPU's memory: frames of connections that share its
//! sets come where their entries say, each connection's in order and every one
//! counted, whatever the memory's latency, while entries are changed under them.

mod common;

use common::{Esw, HOST_FNS, QDEPTH, VPORTS, doorbell};
use pci_testing::{HOST, IOVA, pattern};
use pcie_link::tlp::Request;
use std::collections::{HashMap, VecDeque};

const CTRLQ: u16 = 2;
/// The controlq's classes, commands and actions.
const CLASS_TABLE: u8 = 0;
const CLASS_EXACT: u8 = 1;
const CLASS_FLOWS: u8 = 5;
const SET: u8 = 0;
const DEL: u8 = 1;
const READ: u8 = 2;
const FORWARD: u8 = 0;
const DROP: u8 = 1;
const CT: u8 = 2;
const OK: u8 = 0;
const ERR: u8 = 1;

const KEY_LEN: usize = dpu0::params::KEY_BYTES as usize;
const EXACT_LEN: usize = dpu0::params::EXACT_BYTES as usize;
const COUNTERS_LEN: usize = 16;
/// The registers of the table in memory, and of the frames it has dropped.
const FLOWS: u64 = 0x64;
const LOST: u64 = 0x68;

/// A set of the table in memory: `WAYS` entries of `LEN` bytes.
const WAYS: usize = 4;
const LEN: usize = 64;

const ZONE: u16 = 9;
const UDP: u8 = 17;
/// Where in a frame its number is, after its ports.
const ID: usize = 38;

/// Connection `i`'s protocol, addresses and ports, a value of the table.
fn value(i: usize) -> [u8; EXACT_LEN] {
    let [lo, hi, top, ..] = i.to_le_bytes();
    let tuple = [UDP, 10, top, hi, lo, 10, 0, 0, 2, 0x10, lo, 0, 53];
    let mut v = [0; EXACT_LEN];
    v[..13].copy_from_slice(&tuple);
    v
}

/// The kernel's `crc32_le`, from 0.
fn crc32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |c, _| {
            (c >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(c & 1))
        })
    })
}

/// Connection `i`'s set in a table of `sets` in memory.
fn set_of(i: usize, sets: usize) -> usize {
    crc32(&[&ZONE.to_le_bytes()[..], &value(i)].concat()) as usize % sets
}

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }
}

/// The first `each` connections of each of the first `sets` sets, of a table
/// of `1 << log2` in memory.
fn crowded(sets: usize, each: usize, log2: u8) -> Vec<usize> {
    let of = |set| (0..).filter(move |&i| set_of(i, 1 << log2) == set);
    (0..sets).flat_map(|set| of(set).take(each)).collect()
}

/// What the device writes for `cmd`, given `room` bytes to.
fn command(esw: &mut Esw, cmd: &[u8], room: usize) -> Vec<u8> {
    let d = &mut esw.ecpf.d;
    let bufs = [d.data(cmd, 0), d.buffer(room, true)];
    let len = d.run(CTRLQ, &bufs) as usize;
    d.mem(bufs[1].addr, len)
}

/// Command `op` of the match of connection `i`.
fn of(op: u8, i: usize) -> Vec<u8> {
    let [lo, hi] = ZONE.to_le_bytes();
    [&[CLASS_FLOWS, op, 0, 0, 0, 0, lo, hi][..], &value(i)].concat()
}

struct Bench {
    esw: Esw,
    rng: Rng,
    /// The table: its address, its sets, and where each connection is in it.
    base: u64,
    sets: usize,
    places: HashMap<usize, u64>,
    /// The controlq's doorbell, found before there is anything under way, which
    /// a register read would wait for.
    kick: Request,
    /// Each frame's connection and where it is to go, as the table was then.
    sent: Vec<(usize, Option<usize>)>,
    /// The frames that came to each vport, and the CPU port, by number.
    got: Vec<Vec<usize>>,
}

const CPU: usize = VPORTS as usize;

impl Bench {
    /// A table of `1 << log2` sets, and a ct rule for all the uplink's.
    fn new(seed: u64, log2: u8) -> Self {
        let mut esw = Esw::new();
        for f in 0..HOST_FNS {
            esw.host[f].post(2 * QDEPTH);
        }
        esw.ecpf.post(2 * QDEPTH);
        let sets = 1 << log2;
        let bytes = sets * WAYS * LEN;
        let base = esw.ecpf.d.alloc(bytes as u64, 4096);
        esw.ecpf.d.set_mem(base, &vec![0; bytes]);
        let kick = doorbell(&mut esw.ecpf, CTRLQ);
        let mut b = Self {
            esw,
            kick,
            rng: Rng(seed + 1),
            base,
            sets,
            places: HashMap::new(),
            sent: Vec::new(),
            got: vec![Vec::new(); CPU + 1],
        };
        assert_eq!(b.start(log2, base), [OK]);
        b.rule();
        b
    }

    /// Has the table be at `base`, as the driver has it.
    fn start(&mut self, log2: u8, base: u64) -> Vec<u8> {
        let base = base - HOST + IOVA;
        let cmd = [
            &[CLASS_FLOWS, SET, log2, 0, 0, 0, 0, 0][..],
            &base.to_le_bytes(),
        ]
        .concat();
        command(&mut self.esw, &cmd, 1)
    }

    fn rule(&mut self) {
        let [lo, hi] = ZONE.to_le_bytes();
        let mut cmd = vec![CLASS_TABLE, SET, 0, 0, CT, 1, lo, hi];
        cmd.resize(8 + 2 * KEY_LEN, 0);
        cmd[8 + KEY_LEN] = 0xff; // from the uplink
        cmd[8 + KEY_LEN + 17] = 0xff; // in chain 0
        assert_eq!(command(&mut self.esw, &cmd, 1), [OK]);
    }

    /// A command of the match of connection `i`.
    fn of(&mut self, op: u8, i: usize, room: usize) -> Vec<u8> {
        command(&mut self.esw, &of(op, i), room)
    }

    /// Has the entry of `i` let go of, by a command among what is under way.
    fn queue_del(&mut self, i: usize) {
        let d = &mut self.esw.ecpf.d;
        let bufs = [d.data(&of(DEL, i), 0), d.buffer(1, true)];
        d.add(CTRLQ, &bufs);
        self.esw.ecpf.d.dev.rc().queue(&self.kick);
    }

    /// Puts connection `i` in memory, to go to `vport`, or changes it.
    fn set(&mut self, i: usize, vport: Option<usize>) {
        let set = set_of(i, self.sets);
        let at = self.places.get(&i).copied().unwrap_or_else(|| {
            let d = &mut self.esw.ecpf.d;
            (0..WAYS)
                .map(|w| self.base + ((set * WAYS + w) * LEN) as u64)
                .find(|&at| d.mem(at, 1) == [0])
                .expect("a place in its set")
        });
        self.places.insert(i, at);
        let [lo, hi] = ZONE.to_le_bytes();
        let action = vport.map_or([DROP, 0], |v| [FORWARD, 1 << v]);
        let d = &mut self.esw.ecpf.d;
        d.set_mem(at + 4, &[&action[..], &[lo, hi], &value(i)].concat());
        d.set_mem(at, &[1]);
    }

    fn unset(&mut self, i: usize) {
        let at = self.places.remove(&i).expect("a connection in memory");
        self.esw.ecpf.d.set_mem(at, &[0; LEN]);
    }

    /// Its frames in memory.
    fn stored(&mut self, i: usize) -> (u64, u64) {
        let counts = self.esw.ecpf.d.mem(self.places[&i] + 48, 16);
        let at = |a: usize| u64::from_le_bytes(counts[a..a + 8].try_into().unwrap());
        (at(0), at(8))
    }

    /// What the chip has of its counts, if it has not written them to memory.
    fn cached(&mut self, i: usize) -> Option<(u64, u64)> {
        let out = self.of(READ, i, COUNTERS_LEN + 1);
        assert_eq!(out[COUNTERS_LEN..], [OK]);
        let at = |a: usize| u64::from_le_bytes(out[a..a + 8].try_into().unwrap());
        (at(0) != u64::MAX).then(|| (at(0), at(8)))
    }

    /// Its counts as the driver has them: the chip's, or else those in memory.
    fn counts(&mut self, i: usize) -> (u64, u64) {
        self.cached(i).unwrap_or_else(|| self.stored(i))
    }

    /// A frame of connection `i`, which is to go to `to`.
    fn send(&mut self, i: usize, to: Option<usize>) {
        let mut f = pattern(i as u64, 64);
        f[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
        f[20..22].fill(0);
        f[23] = UDP;
        f[26..38].copy_from_slice(&value(i)[1..13]);
        f[ID..ID + 4].copy_from_slice(&(self.sent.len() as u32).to_le_bytes());
        self.sent.push((i, to));
        self.esw.ecpf.d.dev.rc().eth().push(f);
    }

    fn run_for(&mut self, cycles: usize) {
        self.esw.ecpf.d.dev.rc().run_for(cycles as u64);
    }

    /// Runs until idle, and has what came where it is to go, and in order.
    fn settle(&mut self) {
        self.esw.ecpf.d.dev.rc().run();
        let number = |f: &[u8]| u32::from_le_bytes(f[ID..ID + 4].try_into().unwrap()) as usize;
        assert!(self.esw.ecpf.d.dev.rc().eth().take().is_empty());
        for f in 0..HOST_FNS {
            let net = &mut self.esw.host[f];
            let ids: Vec<_> = std::iter::from_fn(|| net.recv())
                .map(|f| number(&f))
                .collect();
            net.post(ids.len());
            self.got[1 + f].extend(ids);
        }
        let ids: Vec<_> = std::iter::from_fn(|| self.esw.packet_in())
            .map(|(_, f)| number(&f))
            .collect();
        self.esw.ecpf.post(ids.len());
        self.got[CPU].extend(ids);
        for (place, got) in self.got.iter().enumerate() {
            let mut last = HashMap::new();
            for &id in got {
                let (conn, to) = self.sent[id];
                assert_eq!(to, Some(place), "frame {id} of {conn}");
                let before = last.insert(conn, id);
                assert!(
                    before.is_none_or(|b| b < id),
                    "{conn}'s {id} after {before:?}"
                );
            }
        }
    }

    fn lost(&mut self) -> usize {
        self.esw.reg(LOST) as usize
    }

    fn weather(&mut self) {
        let latency = [0, 1, 30, 120, 700][self.rng.below(5)];
        let stall: fn(u64) -> bool = match self.rng.below(3) {
            0 => |_| false,
            1 => |c| c % 2 == 0,
            _ => |c| c.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0,
        };
        let mut rc = self.esw.ecpf.d.dev.rc();
        rc.set_latency(latency);
        rc.set_stalls(stall);
    }
}

#[test]
fn frames_go_by_their_entries_in_memory_and_are_counted() {
    let mut b = Bench::new(0, 4);
    assert_eq!(b.esw.reg(FLOWS), 1 << 16 | 22 << 8 | WAYS as u32);
    b.set(3, Some(2));
    assert_eq!(b.counts(3), (0, 0));
    b.send(3, Some(2));
    b.settle();
    assert_eq!(b.counts(3), (1, 64));
    b.send(3, Some(2));
    b.send(4, Some(CPU));
    b.settle();
    assert_eq!(b.got[2], [0, 1]);
    assert_eq!(b.got[CPU], [2], "one of no entry");
    assert_eq!(b.of(DEL, 3, 1), [OK]);
    assert_eq!(b.cached(3), None);
    assert_eq!(b.stored(3), (2, 128), "in memory once it is let go of");
    b.send(3, Some(2));
    b.settle();
    assert_eq!(b.counts(3), (3, 192), "on from what was in memory");
}

#[test]
fn commands_it_cannot_carry_out_are_refused() {
    let mut b = Bench::new(0, 4);
    let base = b.base;
    assert_eq!(b.start(4, base), [ERR], "started twice");
    let [lo, hi] = ZONE.to_le_bytes();
    let set = [&[CLASS_EXACT, SET, 0, 0, FORWARD, 1, lo, hi][..], &value(1)].concat();
    assert_eq!(
        command(&mut b.esw, &set, 3),
        [ERR],
        "an entry past the memory"
    );
    assert_eq!(command(&mut b.esw, &[CLASS_EXACT, DEL, 0, 0], 1), [ERR]);
    // Without one.
    b.esw.reset_ecpf();
    assert_eq!(b.esw.reg(FLOWS) >> 16, 0, "not in use after a reset");
    assert_eq!(b.of(DEL, 1, 1), [ERR], "of no table");
    assert_eq!(b.start(23, base), [ERR], "more sets than there may be");
    assert_eq!(b.start(4, base + 0x100), [ERR], "not at a page");
    let at = command(&mut b.esw, &set, 3);
    assert_eq!(at[2..], [OK]);
    assert_eq!(b.start(4, base), [ERR], "an entry with no place in it");
}

/// Sets full of connections, with entries changed, taken out and put back among
/// their frames.
#[test]
fn connections_that_share_sets_keep_their_order_and_counts() {
    let conns = crowded(4, WAYS, 5);
    std::thread::scope(|s| {
        for t in 0..8 {
            let conns = &conns;
            s.spawn(move || {
                for seed in (t..48).step_by(8) {
                    sharing(seed, conns);
                }
            });
        }
    });
}

fn sharing(seed: u64, conns: &[usize]) {
    let mut b = Bench::new(seed, 5);
    let mut to = HashMap::new();
    let mut counts = HashMap::<usize, u64>::new();
    for &i in conns {
        let vport = 1 + b.rng.below(HOST_FNS);
        b.set(i, Some(vport));
        to.insert(i, Some(vport));
    }
    for _ in 0..40 {
        b.weather();
        // No more than a queue holds.
        for _ in 0..QDEPTH {
            // Mostly of a few, for frames that follow their own.
            let most = [conns.len(), 6, 6][b.rng.below(3)];
            let i = conns[b.rng.below(most)];
            let dest = to.get(&i).copied().unwrap_or(Some(CPU));
            b.send(i, dest);
            if to.contains_key(&i) {
                *counts.entry(i).or_default() += 1;
            }
            match b.rng.below(12) {
                0..=2 => b.run_for(1 + b.rng.0 as usize % 80),
                3 => {
                    let i = conns[b.rng.below(conns.len())];
                    let seen = b.cached(i);
                    let most = counts.get(&i).copied().unwrap_or(0);
                    assert!(seen.is_none_or(|(n, _)| n <= most), "seed {seed}: {i}");
                }
                _ => {}
            }
        }
        b.settle();
        // An entry changed with none of its frames under way.
        let i = conns[b.rng.below(conns.len())];
        if to.contains_key(&i) && b.rng.below(3) == 0 {
            assert_eq!(b.of(DEL, i, 1), [OK]);
            assert_eq!(
                b.stored(i).0,
                counts.remove(&i).unwrap_or(0),
                "seed {seed}: {i}"
            );
            b.unset(i);
            assert_eq!(b.of(DEL, i, 1), [OK]);
            to.remove(&i);
        } else {
            let vport = [None, Some(1), Some(2), Some(3)][b.rng.below(4)];
            b.set(i, vport);
            assert_eq!(b.of(DEL, i, 1), [OK]);
            to.insert(i, vport);
        }
    }
    assert_eq!(b.lost(), 0, "seed {seed}");
    let came: usize = b.got.iter().map(Vec::len).sum();
    let due = b.sent.iter().filter(|(_, to)| to.is_some()).count();
    assert_eq!(came, due, "seed {seed}");
    for &i in conns.iter().filter(|i| to.contains_key(i)) {
        assert_eq!(b.of(DEL, i, 1), [OK]);
        let n = counts.get(&i).copied().unwrap_or(0);
        assert_eq!(b.stored(i), (n, 64 * n), "seed {seed}: connection {i}'s");
    }
}

/// Frames a cycle apart, of four sets that are full: however many wait for
/// them, every one is counted.
#[test]
fn every_frame_of_a_burst_is_counted() {
    const LOG2: u8 = 2;
    let conns = crowded(1 << LOG2, WAYS, LOG2);
    std::thread::scope(|s| {
        for t in 0..8 {
            let conns = &conns;
            s.spawn(move || {
                for seed in (t..32).step_by(8) {
                    burst(seed, conns, LOG2);
                }
            });
        }
    });
}

fn burst(seed: u64, conns: &[usize], log2: u8) {
    let mut b = Bench::new(seed, log2);
    for &i in conns {
        b.set(i, None);
    }
    for _ in 0..8 {
        b.weather();
        for _ in 0..300 {
            let i = conns[b.rng.below(conns.len())];
            b.send(i, None);
        }
        // And entries let go of among them.
        for _ in 0..6 {
            let some = 1 + b.rng.below(60);
            b.run_for(some);
            let i = conns[b.rng.below(conns.len())];
            b.queue_del(i);
        }
        b.settle();
        assert_eq!(b.esw.ecpf.d.drain(CTRLQ).len(), 6, "commands done");
    }
    let mut counted = 0;
    for &i in conns {
        assert_eq!(b.of(DEL, i, 1), [OK]);
        counted += b.stored(i).0 as usize;
    }
    assert_eq!(b.lost(), 0, "seed {seed}");
    assert_eq!(counted, b.sent.len(), "seed {seed}");
}

/// A connection's frames wait for its own entry alone, and not for those of
/// others, however long they take.
#[test]
fn a_connection_is_not_held_up_by_anothers_read() {
    let mut b = Bench::new(0, 5);
    assert_ne!(set_of(1, b.sets), set_of(2, b.sets));
    b.set(1, Some(1));
    b.set(2, Some(2));
    b.esw.ecpf.d.dev.rc().set_latency(10_000);
    b.send(1, Some(1));
    // Until it waits, its set read.
    b.run_for(150);
    b.esw.ecpf.d.dev.rc().set_latency(0);
    b.send(2, Some(2));
    b.run_for(3000);
    assert!(b.esw.host[1].recv().is_some(), "held up");
    assert_eq!(b.esw.host[0].recv(), None, "its entry not yet read");
    b.settle();
    assert_eq!(b.got[1], [0]);
    assert_eq!((b.counts(1), b.counts(2)), ((1, 64), (1, 64)));
}

/// A connection's frames among those of no entry, each a read of its own.
#[test]
fn a_busy_connection_among_others_misses_loses_no_frame() {
    let mut b = Bench::new(0, 5);
    b.esw.ecpf.d.dev.rc().set_latency(400);
    b.set(1, None);
    for n in 0..1500 {
        b.send(1, None);
        if n % 100 == 0 {
            b.send(1000 + n, Some(CPU));
        }
        b.run_for(4);
        if n % 500 == 0 {
            b.esw.ecpf.post(8);
        }
    }
    b.settle();
    assert_eq!(b.lost(), 0);
    assert_eq!(b.got[CPU].len(), 15);
    assert_eq!(b.counts(1).0, 1500);
}

/// An entry changed while its frames keep coming: once the command that lets
/// go of the old one is done, none goes by it.
#[test]
fn a_change_is_taken_by_every_frame_after_its_command() {
    let mut b = Bench::new(0, 5);
    b.set(1, Some(1));
    let mut late = VecDeque::new();
    for round in 0..12 {
        b.esw.ecpf.d.dev.rc().set_latency([0, 40, 300][round % 3]);
        let new = 1 + (round + 1) % HOST_FNS;
        b.set(1, Some(new));
        assert_eq!(b.of(DEL, 1, 1), [OK]);
        for _ in 0..QDEPTH / 2 {
            late.push_back(b.sent.len());
            b.send(1, Some(new));
            b.run_for(3);
        }
        b.settle();
    }
    let came: usize = b.got.iter().map(Vec::len).sum();
    assert_eq!(came, late.len());
}

/// The same, with the old entry read before it was changed and on its way for
/// longer than the command takes: no frame after that goes by it.
#[test]
fn an_old_entry_still_on_its_way_is_not_taken_after_a_change() {
    for early in 0..24 {
        let mut b = Bench::new(0, 5);
        b.set(1, Some(1));
        b.esw.ecpf.d.dev.rc().set_latency(1200 + early);
        b.send(1, Some(1));
        // Until it waits, its set read.
        b.run_for(150);
        b.set(1, Some(2));
        b.esw.ecpf.d.dev.rc().set_latency(0);
        b.queue_del(1);
        b.settle();
        assert_eq!(b.esw.ecpf.d.drain(CTRLQ).len(), 1, "the command done");
        b.send(1, Some(2));
        b.settle();
        assert_eq!(
            (&b.got[1][..], &b.got[2][..]),
            (&[0][..], &[1][..]),
            "{early}"
        );
        assert_eq!(b.of(DEL, 1, 1), [OK]);
        assert_eq!(b.stored(1), (2, 128));
    }
}

/// Frames that go back right behind a command that lets go of their entry: each
/// is counted.
#[test]
fn frames_right_behind_a_command_are_counted_too() {
    let conns = crowded(1, 2, 5);
    for gap in 0..16 {
        let mut b = Bench::new(0, 5);
        b.set(conns[0], Some(1));
        b.set(conns[1], Some(2));
        b.send(conns[1], Some(2));
        b.settle();
        // One to wait for memory, and those of its set behind it: one
        // that the command waits for, and more that come meanwhile.
        b.esw.ecpf.d.dev.rc().set_latency(1200);
        b.send(conns[0], Some(1));
        b.send(conns[1], Some(2));
        b.run_for(150);
        b.esw.ecpf.d.dev.rc().set_latency(0);
        b.queue_del(conns[1]);
        b.run_for(500 + gap);
        for _ in 0..5 {
            b.send(conns[1], Some(2));
        }
        b.settle();
        assert_eq!(b.esw.ecpf.d.drain(CTRLQ).len(), 1, "the command done");
        assert_eq!((b.got[1].len(), b.got[2].len()), (1, 7), "{gap}");
        assert_eq!(b.of(DEL, conns[1], 1), [OK]);
        assert_eq!(b.stored(conns[1]), (7, 7 * 64), "{gap}");
    }
}

/// Frames of a set that is being read for one before them, at every distance
/// from it.
#[test]
fn frames_behind_a_read_of_their_set_are_all_counted() {
    let conns = crowded(1, WAYS, 5);
    let mut b = Bench::new(0, 5);
    for &i in &conns {
        b.set(i, Some(1));
    }
    for round in 0..240 {
        let first = round % conns.len();
        b.send(conns[first], Some(1));
        b.run_for(1 + round % 120);
        for c in (0..conns.len()).filter(|&c| c != first) {
            b.send(conns[c], Some(1));
        }
        b.settle();
    }
    assert_eq!(b.got[1].len(), 240 * conns.len());
    for &i in &conns {
        assert_eq!(b.of(DEL, i, 1), [OK]);
        assert_eq!(b.stored(i).0, 240, "{i}'s");
    }
}

/// Without its memory, what waits goes on, and the chip lets go of it.
#[test]
fn a_reset_lets_go_of_the_memory() {
    let mut b = Bench::new(0, 5);
    b.esw.ecpf.d.dev.rc().set_latency(500);
    b.set(1, Some(1));
    for _ in 0..QDEPTH / 2 {
        b.send(1, Some(1));
    }
    b.run_for(120);
    b.esw.ecpf.d.reset();
    b.esw.ecpf.d.dev.rc().run();
    assert_eq!(b.esw.reg(FLOWS) >> 16, 0, "still in use");
    assert_eq!(b.counted_in_memory(), 0);
}

impl Bench {
    /// The frames counted in memory.
    fn counted_in_memory(&mut self) -> u64 {
        let conns: Vec<_> = self.places.keys().copied().collect();
        conns.into_iter().map(|i| self.stored(i).0).sum()
    }
}

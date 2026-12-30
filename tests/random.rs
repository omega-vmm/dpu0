//! Frames between every place at once, at random times, with the host's
//! memory slow and the links stalling: each comes whole, once and in order
//! wherever its rule sends it, by its connection or not, and nowhere else,
//! and is counted, while rules and connections are set and read. Then the
//! same with queues overrun, and with either link or both reset at random,
//! which may lose frames but not change them. The RTL checks the packet buffer's slots all the while
//! (`dpu0_esw_check`).

mod common;

use common::{Esw, HOST_FNS, QDEPTH, VPORTS, doorbell};
use pci_host::pattern;
use pcie_link::tlp::Request;
use std::collections::HashMap;
use virtio_host::driver::net::{HDR_LEN, TXQ};

/// Places frames go: each vport, then the CPU port.
const PLACES: usize = VPORTS as usize + 1;
const CPU: usize = PLACES - 1;
const UPLINK: usize = 0;

/// A frame's key, and where a rule has its mask.
const KEY_LEN: usize = dpu0::params::KEY_BYTES as usize;
const MASK: usize = 8 + KEY_LEN;
const CTRLQ: u16 = 2;
/// `dpu0_ctrl`'s commands on the flow table: a rule's length and actions.
const SET: u8 = 0;
const READ: u8 = 2;
const RULE_LEN: usize = MASK + KEY_LEN;
const DROP: u8 = 1;
const CT: u8 = 2;
const COUNTERS_LEN: usize = 16;
/// Its commands' class for the exact table, and a connection's length.
const CLASS_EXACT: u8 = 1;
/// And for the edits, and one's length.
const CLASS_EDIT: u8 = 4;
const EDIT_CMD_LEN: usize = 48;
const CONN_LEN: usize = 8 + dpu0::params::EXACT_BYTES as usize;
/// A connection's result: another lookup, as it is tracked and established.
const NEXT: [u8; 2] = [4, 3];
const ZONE: u16 = 9;

/// The vports each rule forwards to, none to drop. Rule i matches the
/// destination MAC address `mac(i)`; one past them misses, to the CPU port.
const RULES: [&[usize]; 5] = [&[1], &[2], &[0, 3], &[], &[0, 1, 2, 3]];
const MISS: usize = RULES.len();
/// Those that have the source MAC address made this, by an edit.
const EDITED: [usize; 3] = [0, 2, 4];
const EDIT: u8 = 5;
const SOURCE: [u8; 6] = [2, 0xed, 0x17, 0xed, 0x17, 0xed];
/// Then a ct rule, for `mac(TRACKED)`, to chain 1, and there a rule that
/// takes the frames of a connection, to a function each side of it.
const TRACKED: usize = MISS + 1;
const CT_RULE: usize = 8;
const CONN_RULE: usize = 9;
const CONN_TO: usize = 2;
/// The connections, by source port, those of even number in the table.
const CONNS: usize = 12;

const fn mac(rule: usize) -> [u8; 6] {
    [2, 0, 0, 0, 0, rule as u8]
}

/// Where in a frame its number is, after a UDP datagram's ports.
const ID: usize = 38;
const UDP: u8 = 17;

/// Connection `i`'s addresses and ports.
const fn tuple(i: usize) -> [u8; 12] {
    [10, 0, 0, 1, 10, 0, 0, 2, 0x10, i as u8, 0, 53]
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

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// A frame sent: from a vport or the CPU port, to these places.
struct Sent {
    from: usize,
    to: Vec<usize>,
    /// The rules may go before it is looked up, and it miss.
    may_miss: bool,
    bytes: Vec<u8>,
}

struct Bench {
    esw: Esw,
    rng: Rng,
    sent: Vec<Sent>,
    /// Each place's frames, by number.
    got: Vec<Vec<usize>>,
    /// What each rule is to have counted: frames and bytes.
    counts: [(u64, u64); RULES.len()],
    /// And the ct rule, the rule after it, and each connection there.
    tracked: [(u64, u64); 2],
    conn_counts: [(u64, u64); CONNS],
    conn_entries: [Option<u16>; CONNS],
    /// Each host function's doorbell, then the CPU port's and the controlq's.
    doorbells: Vec<Request>,
}

impl Bench {
    fn new(seed: u64) -> Self {
        let mut b = Self {
            esw: Esw::new(),
            rng: Rng(seed + 1),
            sent: Vec::new(),
            got: vec![Vec::new(); PLACES],
            counts: Default::default(),
            tracked: Default::default(),
            conn_counts: Default::default(),
            conn_entries: Default::default(),
            doorbells: Vec::new(),
        };
        b.find_doorbells();
        b.install();
        b
    }

    fn find_doorbells(&mut self) {
        let esw = &mut self.esw;
        let nets = esw.host.iter_mut().chain([&mut esw.ecpf]);
        self.doorbells = nets.map(|net| doorbell(net, TXQ)).collect();
        self.doorbells.push(doorbell(&mut esw.ecpf, CTRLQ));
    }

    /// `cmd`'s result, `result` bytes of it, and its ack. Its doorbell goes on
    /// the link among what is under way, which a register read would wait for.
    fn command(&mut self, cmd: &[u8], result: usize) -> Vec<u8> {
        let d = &mut self.esw.ecpf.d;
        let bufs = [d.data(cmd, 0), d.buffer(result + 1, true)];
        d.add(CTRLQ, &bufs);
        {
            let mut rc = d.dev.rc();
            rc.queue(&self.doorbells[HOST_FNS + 1]);
            rc.run();
        }
        let (_, len) = d.take_used(CTRLQ).expect("the command carried out");
        assert_eq!(len as usize, result + 1);
        let out = d.mem(bufs[1].addr, result + 1);
        assert_eq!(out[result], 0, "VIRTIO_NET_OK");
        out
    }

    fn install(&mut self) {
        let mut edit = [0; EDIT_CMD_LEN];
        (edit[0], edit[1], edit[2]) = (CLASS_EDIT, SET, EDIT);
        // A write of 6 bytes to byte 6.
        (edit[9], edit[10]) = (6, 6);
        edit[24..30].copy_from_slice(&SOURCE);
        self.command(&edit, 0);
        for (i, vports) in RULES.iter().enumerate() {
            let mut cmd = [0; RULE_LEN];
            cmd[5] = if EDITED.contains(&i) { EDIT } else { 0 };
            (cmd[1], cmd[2]) = (SET, i as u8);
            if vports.is_empty() {
                cmd[4] = DROP;
            }
            cmd[6] = vports.iter().map(|v| 1 << v).sum();
            // The key's destination MAC address, and its mask.
            cmd[10..16].copy_from_slice(&mac(i));
            cmd[MASK + 2..MASK + 8].fill(0xff);
            self.command(&cmd, 0);
        }
        self.counts = Default::default();
        let mut ct = [0; RULE_LEN];
        (ct[1], ct[2], ct[4], ct[5]) = (SET, CT_RULE as u8, CT, 1);
        ct[6..8].copy_from_slice(&ZONE.to_le_bytes());
        ct[10..16].copy_from_slice(&mac(TRACKED));
        ct[MASK + 2..MASK + 8].fill(0xff);
        // In chain 0 alone.
        ct[MASK + 17] = 0xff;
        self.command(&ct, 0);
        let mut after = [0; RULE_LEN];
        (after[1], after[2], after[6]) = (SET, CONN_RULE as u8, 1 << CONN_TO);
        // The key's chain, and its mask.
        (after[8 + 17], after[MASK + 17]) = (1, 0xff);
        self.command(&after, 0);
        self.tracked = Default::default();
        for i in (0..CONNS).step_by(2) {
            self.connect(i);
        }
    }

    /// Sets connection `i`, its counters cleared.
    fn connect(&mut self, i: usize) {
        let mut cmd = [0; CONN_LEN];
        (cmd[0], cmd[1]) = (CLASS_EXACT, SET);
        cmd[6..8].copy_from_slice(&ZONE.to_le_bytes());
        cmd[4..6].copy_from_slice(&NEXT);
        cmd[8] = UDP;
        cmd[9..21].copy_from_slice(&tuple(i));
        let out = self.command(&cmd, 2);
        let at = u16::from_le_bytes([out[0], out[1]]);
        assert!(self.conn_entries[i].is_none_or(|e| e == at));
        self.conn_entries[i] = Some(at);
        self.conn_counts[i] = (0, 0);
    }

    fn read(&mut self, class: u8, entry: u16) -> (u64, u64) {
        let [lo, hi] = entry.to_le_bytes();
        let out = self.command(&[class, READ, lo, hi], COUNTERS_LEN);
        let at = |i: usize| u64::from_le_bytes(out[i..i + 8].try_into().unwrap());
        (at(0), at(8))
    }

    /// Makes the bench as slow as it may be for a while.
    fn weather(&mut self) {
        let latency = self.rng.pick(&[0, 1, 30, 120]);
        let stalls: [fn(u64) -> bool; 4] = [
            |_| false,
            |c| c % 2 == 0,
            |c| c % 7 < 3,
            |c| c.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0,
        ];
        let stall = self.rng.pick(&stalls);
        let mut rc = self.esw.ecpf.d.dev.rc();
        rc.set_latency(latency);
        rc.set_stalls(stall);
    }

    /// A frame from `from`, by a random rule of `rules`; from the CPU port,
    /// to that rule's first place alone, by its tag.
    fn frame(&mut self, from: usize, rules: &[usize]) -> Sent {
        let rule = self.rng.pick(rules);
        let mut to = RULES.get(rule).map_or(vec![CPU], |r| r.to_vec());
        if from == CPU {
            to = vec![self.rng.below(VPORTS.into())];
            if !rules.contains(&2) {
                // No rule here goes to the uplink, so neither does this.
                to = vec![1 + self.rng.below(HOST_FNS)];
            }
        }
        let conn = self.rng.below(CONNS);
        if rule == TRACKED && from != CPU && conn.is_multiple_of(2) {
            to = vec![CONN_TO];
        }
        let len = self.rng.pick(&[42, 60, 63, 64, 65, 128, 129, 700, 1514]);
        let mut bytes = pattern(self.sent.len() as u64 + 1, len);
        bytes[..6].copy_from_slice(&mac(rule));
        // An EtherType of no protocol the parser knows.
        bytes[12..14].copy_from_slice(&[0x88, 0xb5]);
        if rule == TRACKED {
            bytes[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
            bytes[20..22].fill(0);
            bytes[23] = UDP;
            bytes[26..38].copy_from_slice(&tuple(conn));
        }
        bytes[ID..ID + 4].copy_from_slice(&(self.sent.len() as u32).to_le_bytes());
        Sent {
            from,
            to,
            may_miss: false,
            bytes,
        }
    }

    /// Puts `f` where its source sends it from in the cycles run next.
    fn send(&mut self, f: Sent) {
        let rule = usize::from(f.bytes[5]);
        let len = f.bytes.len() as u64;
        let count = |(frames, bytes): &mut (u64, u64)| {
            *frames += 1;
            *bytes += len;
        };
        if f.from != CPU {
            if let Some(counts) = self.counts.get_mut(rule) {
                count(counts);
            }
            if rule == TRACKED {
                count(&mut self.tracked[0]);
                if f.to == [CONN_TO] {
                    count(&mut self.tracked[1]);
                    count(&mut self.conn_counts[usize::from(f.bytes[35])]);
                }
            }
        }
        if f.from == UPLINK {
            self.esw.ecpf.d.dev.rc().eth().push(f.bytes.clone());
        } else {
            let tag = [f.to.first().map_or(0, |&v| v as u8), 0, 0, 0];
            let (net, tag) = match f.from {
                CPU => (&mut self.esw.ecpf, &tag[..]),
                f => (&mut self.esw.host[f - 1], &[][..]),
            };
            let chain = [&[0; HDR_LEN], tag, &f.bytes].concat();
            let buf = net.d.data(&chain, 0);
            net.d.add(TXQ, &[buf]);
            let kick = &self.doorbells[f.from - 1];
            net.d.dev.rc().queue(kick);
        }
        self.sent.push(f);
    }

    fn run_for(&mut self, most: usize) {
        let cycles = self.rng.below(most) as u64;
        self.esw.ecpf.d.dev.rc().run_for(cycles);
    }

    /// Runs until idle, and takes in what came to each place.
    fn settle(&mut self) {
        self.esw.ecpf.d.dev.rc().run();
        let mut came: Vec<(usize, Vec<u8>)> = Vec::new();
        let wire = self.esw.ecpf.d.dev.rc().eth().take();
        came.extend(wire.into_iter().map(|f| (UPLINK, f)));
        for f in 0..HOST_FNS {
            let net = &mut self.esw.host[f];
            let frames: Vec<_> = std::iter::from_fn(|| net.recv()).collect();
            net.post(frames.len());
            came.extend(frames.into_iter().map(|b| (1 + f, b)));
            net.d.drain(TXQ);
        }
        let ins: Vec<_> = std::iter::from_fn(|| self.esw.packet_in()).collect();
        self.esw.ecpf.post(ins.len());
        self.esw.ecpf.d.drain(TXQ);
        for (vport, bytes) in ins {
            let from = self.sent[self.number(&bytes)].from;
            assert_eq!(usize::from(vport), from, "the vport of a packet-in");
            came.push((CPU, bytes));
        }
        for (place, bytes) in came {
            let id = self.number(&bytes);
            let f = &self.sent[id];
            let edited = place != CPU && f.from != CPU && EDITED.contains(&f.bytes[5].into());
            assert_eq!(bytes[6..12] == SOURCE, edited, "frame {id} at {place}");
            assert!(
                f.to.contains(&place) || f.may_miss && place == CPU,
                "frame {id} at {place}"
            );
            self.got[place].push(id);
        }
    }

    /// Which frame sent `bytes` is, whole.
    fn number(&self, bytes: &[u8]) -> usize {
        assert!(bytes.len() >= ID + 4, "part of a frame: {bytes:x?}");
        let id = u32::from_le_bytes(bytes[ID..ID + 4].try_into().unwrap()) as usize;
        assert!(
            self.sent.get(id).is_some_and(|f| {
                f.bytes[..6] == bytes[..6]
                    && f.bytes[12..] == bytes[12..]
                    && (f.bytes[6..12] == bytes[6..12] || bytes[6..12] == SOURCE)
            }),
            "not a frame sent: {bytes:x?}"
        );
        id
    }

    /// Every place has had each source's frames once, in order.
    fn assert_in_order(&self) {
        for (place, got) in self.got.iter().enumerate() {
            let mut last = HashMap::new();
            for &id in got {
                let from = self.sent[id].from;
                let before = last.insert(from, id);
                assert!(
                    before.is_none_or(|b| b < id),
                    "at {place} from {from}: {id} after {before:?}"
                );
            }
        }
    }

    /// Frames from every source, no more to a place than its queue holds,
    /// so that none is lost.
    fn lossless_round(&mut self) {
        self.weather();
        let first = self.sent.len();
        let mut room = [QDEPTH; PLACES];
        for _ in 0..24 {
            let from = self.rng.below(PLACES);
            let f = self.frame(from, &[0, 1, 2, 3, 4, MISS, TRACKED, TRACKED]);
            if f.to.iter().any(|&p| room[p] == 0) {
                continue;
            }
            f.to.iter().for_each(|&p| room[p] -= 1);
            self.send(f);
            // Now and then with commands among them, each its own time.
            match self.rng.below(6) {
                0 => _ = self.read(0, CT_RULE as u16),
                1 => _ = self.read(CLASS_EXACT, self.conn_entries[0].unwrap()),
                2 => {
                    // One of no frame, whose set another may be in.
                    let mut cmd = [0; CONN_LEN];
                    (cmd[0], cmd[1], cmd[8]) = (CLASS_EXACT, SET, UDP);
                    cmd[4..6].copy_from_slice(&NEXT);
                    cmd[9] = self.rng.below(256) as u8;
                    self.command(&cmd, 2);
                }
                _ => self.run_for(60),
            }
        }
        self.settle();
        for (id, f) in self.sent.iter().enumerate().skip(first) {
            for (place, got) in self.got.iter().enumerate() {
                let want = usize::from(f.to.contains(&place));
                let n = got.iter().filter(|&&g| g == id).count();
                assert_eq!(n, want, "frame {id}, from {}, at {place}", f.from);
            }
        }
        self.assert_in_order();
    }

    fn assert_counted(&mut self) {
        for rule in 0..RULES.len() {
            let counts = self.read(0, rule as u16);
            assert_eq!(counts, self.counts[rule], "rule {rule}'s counts");
        }
        for (i, rule) in [CT_RULE, CONN_RULE].into_iter().enumerate() {
            assert_eq!(self.read(0, rule as u16), self.tracked[i], "rule {rule}'s");
        }
        for i in 0..CONNS {
            if let Some(at) = self.conn_entries[i] {
                assert_eq!(self.read(CLASS_EXACT, at), self.conn_counts[i], "{i}'s");
            }
        }
    }
}

/// `run` for each seed, on as many threads as there are; the seed that
/// fails is in the message.
fn for_seeds(n: u64, run: fn(u64)) {
    let next = std::sync::atomic::AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if seed >= n {
                        break;
                    }
                    let failed = std::panic::catch_unwind(|| run(seed)).is_err();
                    assert!(!failed, "seed {seed} failed");
                }
            });
        }
    });
}

#[test]
fn every_frame_comes_whole_once_and_in_order() {
    for_seeds(32, |seed| {
        let mut b = Bench::new(seed);
        for f in 0..HOST_FNS {
            b.esw.host[f].post(2 * QDEPTH);
        }
        b.esw.ecpf.post(2 * QDEPTH);
        for _ in 0..12 {
            b.lossless_round();
        }
        b.assert_counted();
    });
}

/// The uplink's frames a beat each and a cycle apart, by two rules and by a
/// few connections, with commands among them: each is counted, whether or
/// not its queue has room.
#[test]
fn frames_a_cycle_apart_are_each_counted() {
    for_seeds(16, |seed| {
        let mut b = Bench::new(seed);
        for round in 0..16 {
            // For longer than a command takes, which so comes among them.
            for _ in 0..500 {
                let mut f = b.frame(UPLINK, &[3, 3, TRACKED, TRACKED, TRACKED]);
                f.bytes.resize(60, 0);
                b.send(f);
            }
            b.esw.ecpf.d.dev.rc().run_for(1 + seed);
            if round % 2 == 0 {
                b.read(0, CT_RULE as u16);
            } else {
                b.read(CLASS_EXACT, b.conn_entries[2].unwrap());
            }
            b.settle();
        }
        b.assert_in_order();
        b.assert_counted();
    });
}

/// 64 bytes a cycle: `n` frames of a beat take little more than `n` cycles.
#[test]
fn the_uplink_takes_a_frame_a_cycle() {
    const FRAMES: u64 = 1000;
    let mut b = Bench::new(0);
    for _ in 0..FRAMES {
        let mut f = b.frame(UPLINK, &[3]);
        f.bytes.resize(64, 0);
        b.send(f);
    }
    let mut rc = b.esw.ecpf.d.dev.rc();
    let mut cycles = 0;
    while rc.busy() {
        rc.run_for(1);
        cycles += 1;
    }
    drop(rc);
    assert!(cycles < FRAMES + 50, "{FRAMES} frames in {cycles} cycles");
    b.assert_counted();
}

#[test]
fn overrun_queues_lose_frames_but_change_none() {
    for_seeds(16, |seed| {
        let mut b = Bench::new(seed);
        for _ in 0..4 {
            b.weather();
            // Replicated for the most part, to more than the few buffers
            // and the queue of each place take.
            for _ in 0..60 {
                let from = b.rng.below(PLACES);
                let f = b.frame(from, &[2, 4, 4, MISS]);
                b.send(f);
                b.run_for(30);
            }
            b.settle();
            // Those that waited for the buffers posted since.
            b.settle();
            b.settle();
            b.assert_in_order();
        }
        for f in 0..HOST_FNS {
            b.esw.host[f].post(2 * QDEPTH);
        }
        b.esw.ecpf.post(2 * QDEPTH);
        b.settle();
        b.lossless_round();
    });
}

#[test]
fn resets_lose_frames_but_change_none() {
    for_seeds(48, |seed| {
        let mut b = Bench::new(seed);
        for _ in 0..6 {
            b.weather();
            let ecpf = b.rng.below(2) == 0;
            // The host's link too, and out of reset after the DPU's.
            let both = ecpf && b.rng.below(2) == 0;
            // A reset of the DPU's link cuts frames on the uplink short,
            // each way (dpu0_esw), so none are there for one.
            let (sources, rules): (&[_], &[_]) = if ecpf {
                (&[1, 2, 3, CPU], &[0, 1, MISS, TRACKED])
            } else {
                (&[UPLINK, 1, 2, 3, CPU], &[0, 1, 2, 3, 4, MISS, TRACKED])
            };
            let before = b.rng.below(20);
            for i in 0..30 {
                if i == before {
                    let port = if ecpf { &b.esw.ecpf } else { &b.esw.host[0] };
                    port.d.dev.rc().hold_link();
                    if both {
                        b.esw.host[0].d.dev.rc().hold_link();
                    }
                }
                let from = b.rng.pick(sources);
                // What the link in reset would send is not sent.
                let held = i >= before && from != UPLINK && ((from == CPU) == ecpf || both);
                if !held {
                    let mut f = b.frame(from, rules);
                    f.may_miss = ecpf && from != CPU;
                    b.send(f);
                }
                b.run_for(40);
            }
            if ecpf {
                b.esw.ecpf.d.dev.rc().release_link();
                b.esw.reset_ecpf();
                b.conn_entries = Default::default();
                b.install();
                if both {
                    b.run_for(200);
                    b.esw.start_host();
                }
            } else {
                b.esw.start_host();
            }
            b.find_doorbells();
            b.settle();
            b.assert_in_order();
        }
        for f in 0..HOST_FNS {
            b.esw.host[f].post(2 * QDEPTH);
        }
        b.esw.ecpf.post(2 * QDEPTH);
        b.settle();
        b.lossless_round();
    });
}

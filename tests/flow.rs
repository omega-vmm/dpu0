//! The eSwitch's flow table, rules a frame's key is looked up in, and its
//! exact table, connections' too, written by commands on the eSwitch manager's controlq.

mod common;

use common::{Esw, VPORTS};
use dpu0::ecpf::regs::*;
use dpu0::params;
use ohm_test::wide::{self, Link};
use pci_host::{BAR0, Wire};
use pcie_link::tlp::Request;
use virtio_bindings::virtio_net::{VIRTIO_NET_ERR, VIRTIO_NET_OK};
use virtio_host::driver::net::TXQ;

/// The eSwitch manager's controlq, after its queue pair.
const CTRLQ: u16 = 2;

/// A command, as `dpu0_ctrl` lays it out.
const CLASS_TABLE: u8 = 0;
const CLASS_EXACT: u8 = 1;
const CLASS_PARSER: u8 = 2;
const CLASS_KEYSET: u8 = 3;
const CLASS_EDIT: u8 = 4;
const SET: u8 = 0;
const DEL: u8 = 1;
const READ: u8 = 2;
const COMMIT: u8 = 3;
const ACTION_FORWARD: u8 = 0;
const ACTION_DROP: u8 = 1;
const ACTION_CT: u8 = 2;
/// Its keyset is its high half.
const ACTION_EXACT: u8 = 3;
/// Of an entry of the exact table.
const ACTION_NEXT: u8 = 4;
const ROW_DONE: u8 = 1 << 0;
const ROW_IHL: u8 = 1 << 2;
/// `READ`'s result: frames and bytes.
const COUNTERS_LEN: usize = 16;

/// A frame's key, as `dpu0_pkg` lays it out.
const KEY_LEN: usize = params::KEY_BYTES as usize;
/// A value's bytes in the exact table, and the keysets that pick them from the
/// key.
const KEYSETS: u16 = 4;
const EXACT_LEN: usize = params::EXACT_BYTES as usize;
const KEY_VPORT: usize = 0;
const KEY_FLAGS: usize = 1;
const KEY_IPV4: u8 = 1 << 0;
const KEY_L4: u8 = 1 << 1;
const KEY_FRAG: u8 = 1 << 2;
const KEY_FIRST_FRAG: u8 = 1 << 3;
const KEY_ARP: u8 = 1 << 4;
const KEY_DST_MAC: usize = 2;
const KEY_ETHERTYPE: usize = 14;
const KEY_IP_PROTO: usize = 16;
const KEY_CHAIN: usize = 17;
const KEY_CT: usize = 18;
const KEY_FLAGS2: usize = 19;
const CT_TRK: u8 = 1 << 0;
const CT_EST: u8 = 1 << 1;
const CT_RPL: u8 = 1 << 2;
const KEY_IP_SRC: usize = 20;
const KEY_IP_DST: usize = 24;
const KEY_SRC_PORT: usize = 28;
const KEY_DST_PORT: usize = 30;

const TCP: u8 = 6;
const UDP: u8 = 17;

/// A rule: what of a frame's key it matches, and its action.
#[derive(Clone, Copy, Debug)]
struct Rule {
    key: [u8; KEY_LEN],
    mask: [u8; KEY_LEN],
    action: u8,
    chain: u8,
    vports: u16,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            key: [0; KEY_LEN],
            mask: [0; KEY_LEN],
            action: ACTION_FORWARD,
            chain: 0,
            vports: 0,
        }
    }
}

impl Rule {
    fn field(mut self, at: usize, value: &[u8]) -> Self {
        self.key[at..at + value.len()].copy_from_slice(value);
        self.mask[at..at + value.len()].fill(0xff);
        self
    }

    const fn flag(self, flag: u8) -> Self {
        self.flags(flag, flag)
    }

    /// Flags `mask`, those of `set` set and the rest clear.
    const fn flags(mut self, set: u8, mask: u8) -> Self {
        self.key[KEY_FLAGS] |= set;
        self.mask[KEY_FLAGS] |= mask;
        self
    }

    fn in_chain(self, chain: u8) -> Self {
        self.field(KEY_CHAIN, &[chain])
    }

    /// Connection state `mask`, that of `set` set and the rest clear.
    const fn ct_state(mut self, set: u8, mask: u8) -> Self {
        self.key[KEY_CT] = set;
        self.mask[KEY_CT] = mask;
        self
    }

    fn ingress(self, vport: u8) -> Self {
        self.field(KEY_VPORT, &[vport])
    }

    fn dst_mac(self, mac: [u8; 6]) -> Self {
        self.field(KEY_DST_MAC, &mac)
    }

    fn ethertype(self, ethertype: u16) -> Self {
        self.field(KEY_ETHERTYPE, &ethertype.to_be_bytes())
    }

    fn ip_proto(self, proto: u8) -> Self {
        self.flag(KEY_IPV4).field(KEY_IP_PROTO, &[proto])
    }

    /// The destination address's first `prefix` bytes.
    fn ip_dst(self, addr: [u8; 4], prefix: usize) -> Self {
        self.flag(KEY_IPV4).field(KEY_IP_DST, &addr[..prefix])
    }

    /// ARP's opcode and target IPv4 address.
    fn arp(self, op: u8, tip: [u8; 4]) -> Self {
        self.flag(KEY_ARP)
            .field(KEY_IP_PROTO, &[op])
            .field(KEY_IP_DST, &tip)
    }

    fn dst_port(self, port: u16) -> Self {
        self.flag(KEY_L4).field(KEY_DST_PORT, &port.to_be_bytes())
    }

    fn forward(self, vport: u16) -> Self {
        self.forward_each(&[vport])
    }

    /// A copy to each of `vports`.
    fn forward_each(mut self, vports: &[u16]) -> Self {
        self.action = ACTION_FORWARD;
        self.vports = vports.iter().fold(0, |set, v| set | 1 << v);
        self
    }

    const fn drop(mut self) -> Self {
        self.action = ACTION_DROP;
        self
    }

    /// Its connection in `zone`, then a lookup in chain `chain`.
    const fn ct(mut self, zone: u16, chain: u8) -> Self {
        self.action = ACTION_CT;
        self.chain = chain;
        self.vports = zone;
        self
    }

    /// Its entry in table `number` of the exact table, by `keyset`, and then a
    /// lookup in chain `chain` if that says so or there is none.
    const fn exact(mut self, keyset: u8, number: u16, chain: u8) -> Self {
        self.action = ACTION_EXACT | keyset << 4;
        self.chain = chain;
        self.vports = number;
        self
    }

    /// The `SET` command that puts it in entry `index`.
    fn set(&self, index: u16) -> Vec<u8> {
        let mut cmd = head(CLASS_TABLE, SET, index);
        cmd.extend([self.action, self.chain]);
        cmd.extend(self.vports.to_le_bytes());
        cmd.extend(self.key);
        cmd.extend(self.mask);
        cmd
    }
}

/// A command's class, command and entry.
fn head(class: u8, command: u8, index: u16) -> Vec<u8> {
    let [lo, hi] = index.to_le_bytes();
    vec![class, command, lo, hi]
}

/// The `SET` command that puts `value` in table `number` of the exact table,
/// with its action and what that is of.
fn entry(number: u16, value: &[u8], action: u8, data: u8) -> Vec<u8> {
    let mut cmd = head(CLASS_EXACT, SET, 0);
    cmd.extend([action, data]);
    cmd.extend(number.to_le_bytes());
    cmd.extend(value);
    cmd.resize(8 + EXACT_LEN, 0);
    cmd
}

/// A connection's direction: zone, protocol, and source and destination
/// addresses and ports.
#[derive(Clone, Copy, Debug)]
struct Conn {
    zone: u16,
    proto: u8,
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
}

impl Conn {
    /// The other direction.
    const fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ..self
        }
    }

    /// The `SET` command that puts it in the table.
    fn set(&self, reply: u8) -> Vec<u8> {
        let mut value = vec![self.proto];
        value.extend(self.src.0);
        value.extend(self.dst.0);
        value.extend(self.src.1.to_be_bytes());
        value.extend(self.dst.1.to_be_bytes());
        entry(self.zone, &value, ACTION_NEXT, CT_TRK | CT_EST | reply)
    }

    /// A frame of it, with TCP flags `flags`.
    fn frame(&self, flags: u8) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, self.proto, 0, 0];
        ip.extend(self.src.0);
        ip.extend(self.dst.0);
        ip.extend(self.src.1.to_be_bytes());
        ip.extend(self.dst.1.to_be_bytes());
        if self.proto == TCP {
            ip.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        } else {
            ip.extend([0, 12, 0, 0]);
        }
        ip.extend([7; 20]);
        frame(A, 0x0800, &ip)
    }
}

const OK: u8 = VIRTIO_NET_OK as u8;
const ERR: u8 = VIRTIO_NET_ERR as u8;

impl Esw {
    /// What the device writes for `cmd`, given `room` bytes to write.
    fn command(&mut self, cmd: &[u8], room: usize) -> Vec<u8> {
        let d = &mut self.ecpf.d;
        let mut bufs = vec![d.data(cmd, 0)];
        let out = d.buffer(room, true);
        if room > 0 {
            bufs.push(out);
        }
        let len = d.run(CTRLQ, &bufs) as usize;
        d.mem(out.addr, len)
    }

    fn install(&mut self, index: u16, rule: &Rule) {
        assert_eq!(self.command(&rule.set(index), 1), [OK]);
    }

    fn remove(&mut self, index: u16) {
        assert_eq!(self.command(&head(CLASS_TABLE, DEL, index), 1), [OK]);
    }

    /// Puts `conn` in the exact table, and returns its entry.
    fn connect(&mut self, conn: &Conn, flags: u8) -> u16 {
        self.try_connect(conn, flags).expect("a place for it")
    }

    fn try_connect(&mut self, conn: &Conn, flags: u8) -> Option<u16> {
        match self.command(&conn.set(flags), 3)[..] {
            [lo, hi, OK] => Some(u16::from_le_bytes([lo, hi])),
            [ERR] => None,
            ref r => panic!("{r:x?}"),
        }
    }

    /// Entry `index`'s frames and bytes.
    fn counters(&mut self, index: u16) -> (u64, u64) {
        self.counters_of(CLASS_TABLE, index)
    }

    /// Entry `index`'s frames and bytes, of the table of `class`.
    fn counters_of(&mut self, class: u8, index: u16) -> (u64, u64) {
        let r = self.command(&head(class, READ, index), COUNTERS_LEN + 1);
        assert_eq!(r[COUNTERS_LEN..], [OK]);
        let u64_at = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap());
        (u64_at(0), u64_at(8))
    }
}

const A: [u8; 6] = [0x02, 0, 0, 0, 0, 0xa];
const B: [u8; 6] = [0x02, 0, 0, 0, 0, 0xb];

/// An Ethernet frame to `dst` of `ethertype`, `payload` after its header.
fn frame(dst: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    [
        &dst[..],
        &[0x02, 0, 0, 0, 0, 0xee],
        &ethertype.to_be_bytes(),
        payload,
    ]
    .concat()
}

/// A UDP datagram to `dst`, `options` DWs of IPv4 options in its header,
/// its flags and fragment offset `frag`.
fn udp_with(dst: [u8; 4], port: u16, options: usize, frag: u16) -> Vec<u8> {
    let ihl = 5 + options as u8;
    let mut ip = vec![0x40 | ihl, 0, 0, 0, 0, 0];
    ip.extend(frag.to_be_bytes());
    ip.extend([64, UDP, 0, 0, 10, 0, 0, 2]);
    ip.extend(dst);
    ip.extend(vec![0; 4 * options]);
    ip.extend(4000_u16.to_be_bytes());
    ip.extend(port.to_be_bytes());
    ip.extend([0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    frame(A, 0x0800, &ip)
}

fn udp(dst: [u8; 4], port: u16) -> Vec<u8> {
    udp_with(dst, port, 0, 0)
}

#[test]
fn the_tables_have_their_sizes() {
    let mut esw = Esw::new();
    assert_eq!(u64::from(esw.reg(ENTRIES)), params::ENTRIES);
    assert_eq!(u64::from(esw.reg(CONNS)), params::CONNS);
    assert_eq!(
        u64::from(esw.reg(PARSER)),
        params::PARSE_ROWS | params::PARSE_STEPS << 16
    );
    assert_eq!(u64::from(esw.reg(KEY)), params::KEY_BYTES);
    assert_eq!(
        u64::from(esw.reg(EXACT)),
        params::EXACT_BYTES | (KEYSETS as u64) << 16
    );
}

#[test]
fn a_rule_forwards_the_host_to_the_uplink() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).dst_mac(A).forward(0));
    let hit = frame(A, 0x88b5, &[1; 50]);
    assert_eq!(
        esw.host[0].send(&hit),
        std::slice::from_ref(&hit),
        "on the wire"
    );
    assert_eq!(esw.packet_in(), None, "not to the CPU port");
    let miss = frame(B, 0x88b5, &[2; 50]);
    assert!(esw.host[0].send(&miss).is_empty());
    assert_eq!(esw.packet_in(), Some((1, miss)), "a miss to the CPU port");
}

#[test]
fn a_rule_forwards_the_uplink_to_a_host_vf() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).dst_mac(B).forward(3));
    let f = frame(B, 0x88b5, &[3; 1500]);
    esw.ecpf.arrive(&f);
    assert_eq!(esw.host[2].recv(), Some(f));
    assert_eq!(esw.packet_in(), None);
}

#[test]
fn a_rule_forwards_between_host_functions() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(2).forward(1));
    let f = frame(B, 0x88b5, &[4; 64]);
    assert!(esw.host[1].send(&f).is_empty());
    assert_eq!(esw.host[0].recv(), Some(f));
}

#[test]
fn a_rule_drops_and_counts() {
    let mut esw = Esw::new();
    esw.install(5, &Rule::default().ingress(1).ethertype(0x88b5).drop());
    let f = frame(A, 0x88b5, &[5; 100]);
    for _ in 0..3 {
        assert!(esw.host[0].send(&f).is_empty());
    }
    assert_eq!(esw.packet_in(), None);
    assert_eq!(esw.counters(5), (3, 3 * f.len() as u64));
    assert_eq!(esw.counters(0), (0, 0), "another rule's");
}

#[test]
fn the_lowest_numbered_rule_wins() {
    let mut esw = Esw::new();
    esw.install(1, &Rule::default().ingress(1).forward(0));
    esw.install(
        0,
        &Rule::default().ingress(1).ip_proto(UDP).dst_port(53).drop(),
    );
    let dns = udp([10, 0, 0, 1], 53);
    assert!(esw.host[0].send(&dns).is_empty(), "dropped");
    let other = udp([10, 0, 0, 1], 54);
    assert_eq!(esw.host[0].send(&other), std::slice::from_ref(&other));
    assert_eq!(esw.counters(0).0, 1);
    assert_eq!(esw.counters(1).0, 1);
}

#[test]
fn a_mask_matches_a_prefix() {
    let mut esw = Esw::new();
    esw.install(
        0,
        &Rule::default()
            .ingress(0)
            .ip_dst([10, 1, 2, 0], 3)
            .forward(2),
    );
    let inside = udp([10, 1, 2, 99], 7);
    esw.ecpf.arrive(&inside);
    assert_eq!(esw.host[1].recv(), Some(inside));
    let outside = udp([10, 1, 3, 99], 7);
    esw.ecpf.arrive(&outside);
    assert_eq!(esw.packet_in(), Some((0, outside)));
}

#[test]
fn ports_are_those_of_a_first_fragment_without_options() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).dst_port(53).drop());
    for (f, why) in [
        (udp_with([10, 0, 0, 1], 53, 1, 0), "with options"),
        (udp_with([10, 0, 0, 1], 53, 0, 0x10), "a later fragment"),
        (frame(A, 0x86dd, &[0; 60]), "no IPv4"),
    ] {
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)), "{why} misses");
    }
}

#[test]
fn fragments_are_told_apart() {
    const MF: u16 = 0x2000;
    let mut esw = Esw::new();
    let ipv4 = Rule::default().ingress(1);
    esw.install(0, &ipv4.flags(KEY_IPV4, KEY_IPV4 | KEY_FRAG).forward(0));
    let first = KEY_FRAG | KEY_FIRST_FRAG;
    esw.install(1, &ipv4.flags(first, first).forward(2));
    esw.install(2, &ipv4.flags(KEY_FRAG, first).drop());
    let whole = udp_with([10, 0, 0, 1], 53, 0, 0);
    assert_eq!(esw.host[0].send(&whole), std::slice::from_ref(&whole));
    let head = udp_with([10, 0, 0, 1], 53, 0, MF);
    assert!(esw.host[0].send(&head).is_empty());
    assert_eq!(esw.host[1].recv(), Some(head), "a first fragment");
    for frag in [MF | 0x10, 0x10] {
        assert!(
            esw.host[0]
                .send(&udp_with([10, 0, 0, 1], 53, 0, frag))
                .is_empty()
        );
    }
    assert_eq!(esw.counters(2).0, 2, "later fragments, the last too");
}

#[test]
fn a_frame_shorter_than_its_key_is_looked_up() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).dst_mac(A).forward(0));
    let f = frame(A, 0x88b5, &[]);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f));
}

#[test]
fn a_rule_set_again_replaces_it_and_its_counters() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).drop());
    let f = frame(A, 0x88b5, &[6; 70]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.counters(0).0, 1);
    esw.install(0, &Rule::default().ingress(1).forward(0));
    assert_eq!(esw.counters(0), (0, 0));
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f));
}

#[test]
fn a_rule_deleted_misses() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).drop());
    esw.remove(0);
    let f = frame(A, 0x88b5, &[7; 60]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)));
}

#[test]
fn commands_the_table_cannot_carry_out_are_refused() {
    let mut esw = Esw::new();
    let rule = Rule::default().ingress(1).drop();
    let bad_class = head(CLASS_KEYSET + 1, DEL, 0);
    let mut bad_action = rule.set(0);
    bad_action[4] = ACTION_NEXT;
    let set = rule.set(0);
    for (cmd, why) in [
        (rule.set(params::ENTRIES as u16), "an entry past the table"),
        (rule.forward(VPORTS).set(0), "a vport past the last"),
        (rule.forward_each(&[]).set(0), "a forward to no vport"),
        (bad_action, "an action unknown"),
        (bad_class, "a class unknown"),
        (head(CLASS_TABLE, 3, 0), "a command unknown"),
        (set[..set.len() - 1].to_vec(), "a rule cut short"),
        (
            head(CLASS_TABLE, DEL, 0)[..3].to_vec(),
            "a command cut short",
        ),
    ] {
        assert_eq!(esw.command(&cmd, 1), [ERR], "{why}");
    }
    assert_eq!(
        esw.command(&head(CLASS_TABLE, READ, 0), COUNTERS_LEN),
        [ERR],
        "no room for the counters"
    );
    assert!(
        esw.command(&rule.set(0), 0).is_empty(),
        "no room for the ack"
    );
    let f = frame(A, 0x88b5, &[12; 60]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)), "no rule set");
}

/// The uplink's frames to a function and its own to the uplink, by rules, at
/// once, the host's memory 500 cycles off (`ohm_test::wide`): one goes each
/// way in the cycles 400 Gb/s has for one at 1 GHz, or, of a chip of few
/// chains, as often as those and their reads, one after another, let it.
#[test]
fn offloaded_frames_flow_each_way_at_once() {
    const LEN: usize = 1492;
    const LATENCY: u64 = 500;
    /// The clock's, in ps, of 1 GHz.
    const PERIOD: u64 = 1000;
    const LINK: Link = Link::ideal(LATENCY * PERIOD);
    let pace = 31.max(6 * LATENCY / params::CHAINS);
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).forward(1));
    esw.install(1, &Rule::default().ingress(1).forward(0));
    let n = params::QSIZE as usize;
    esw.host[0].post(n - common::POSTED);
    let numbered = |dst, i: usize| frame(dst, 0x88b5, &[&i.to_le_bytes()[..], &[7; LEN]].concat());
    let down: Vec<_> = (0..n).map(|i| numbered(B, i)).collect();
    let up: Vec<_> = (0..n).map(|i| numbered(A, i)).collect();
    common::queue_frames(&mut esw.host[0], &[], &up);
    let (sent, at) = wide::run(&mut esw.host[0].d.dev.rc(), LINK, PERIOD, |rc| {
        let (mut sent, mut at) = (Vec::new(), Vec::new());
        let mut coming = down.iter();
        let mut cycle = 0;
        while coming.len() > 0 || rc.busy() {
            if cycle % pace == 0
                && let Some(f) = coming.next()
            {
                rc.eth().push(f.clone());
            }
            rc.run_for(1);
            cycle += 1;
            let out = rc.eth().take();
            at.extend(out.iter().map(|_| cycle));
            sent.extend(out);
        }
        (sent, at)
    });
    assert!(sent == up, "{} of {n} frames up", sent.len());
    let got: Vec<_> = std::iter::from_fn(|| esw.host[0].recv()).collect();
    assert!(
        got == down,
        "{} of {n} frames down, {pace} cycles apart",
        got.len()
    );
    // From the first out to the last. Halfway, the chains first read run out
    // and the engine reads more: a stall of some 500 cycles, once, that a
    // ring kept full makes up, and that half the ring alone would be mostly
    // the measure of.
    let (took, most) = (at[n - 1] - at[0], pace * (n as u64 - 1));
    assert!(took <= most, "{n} frames up in {took} cycles, not {most}");
}

/// A function's driver may reset it whatever the others are doing: while one
/// sends all it can, another reset at any point of its own frames, sent and
/// received, is through soon, touches its memory no more, and starts again.
#[test]
fn a_function_resets_amid_anothers_frames() {
    const STATUS: u64 = 0x14;
    /// Longer than what is under way for a function takes.
    const SOON: u64 = 4000;
    for at in (0..1500).step_by(60) {
        let mut esw = Esw::new();
        esw.install(0, &Rule::default().ingress(1).forward(0));
        esw.install(1, &Rule::default().ingress(2).forward(0));
        esw.install(2, &Rule::default().ingress(0).forward(2));
        esw.host[1].post(20);
        let from =
            |dst, n: u8| -> Vec<_> { (0..n).map(|i| frame(dst, 0x88b5, &[i; 1400])).collect() };
        let (steady, cut) = (from(A, 100), from(B, 20));
        for (f, frames) in [(0, &steady), (1, &cut)] {
            common::add_frames(&mut esw.host[f], &[], frames);
        }
        let bells = [0, 1].map(|f| common::doorbell(&mut esw.host[f], TXQ));
        let status = BAR0 + esw.host[1].d.common_offset() + STATUS;
        let status = esw.host[1].d.dev.bar(status);
        let mut took = 0;
        {
            let mut rc = esw.host[1].d.dev.rc();
            bells.iter().for_each(|bell| rc.queue(bell));
            from(A, 20).into_iter().for_each(|f| rc.eth().push(f));
            rc.run_for(at);
            rc.queue(&Request::mem_wr(status, 0x1, 0));
            while rc.request_amid(&Request::mem_rd(status, 0x1)).unwrap().data[0] & 0xff != 0 {
                took += 1;
                rc.run_for(20);
                assert!(took < SOON / 20, "reset at {at}: not through");
            }
            assert!(rc.busy(), "the other still sends");
        }
        // Its rings and its buffers.
        let ram = esw.host[1].d.vqs[0].desc;
        let before = esw.host[1].d.mem(ram, 1 << 17);
        esw.host[1].d.dev.rc().run();
        let after = esw.host[1].d.mem(ram, 1 << 17);
        assert!(after == before, "reset at {at}: its memory");

        let sent = esw.host[0].d.dev.sent();
        let (theirs, its): (Vec<_>, Vec<_>) =
            sent.into_iter().partition(|f| f[..6] == steady[0][..6]);
        assert!(
            theirs == steady,
            "reset at {at}: {} of the other's",
            theirs.len()
        );
        assert!(
            its == cut[..its.len()],
            "reset at {at}: its own, whole and in order"
        );
        esw.host[1].d.restart();
        let f = frame(B, 0x88b5, &[9; 60]);
        assert_eq!(esw.host[1].send(&f), [f]);
        esw.host[1].rx[0].clear();
        esw.host[1].post(30);
        let f = frame(A, 0x88b5, &[99; 1400]);
        esw.ecpf.arrive(&f);
        let got = std::iter::from_fn(|| esw.host[1].recv()).last();
        assert!(got == Some(f), "reset at {at}: the next received");
    }
}

#[test]
fn the_host_and_a_packet_out_share_the_uplink() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).forward(0));
    let (from_host, from_cpu) = (frame(A, 0x88b5, &[8; 300]), frame(B, 0x88b5, &[9; 300]));
    let sent = [esw.host[0].send(&from_host), esw.packet_out(0, &from_cpu)].concat();
    assert_eq!(sent, [from_host, from_cpu]);
}

#[test]
fn a_reset_of_the_eswitch_manager_empties_the_table() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).drop());
    esw.ecpf.d.restart();
    esw.ecpf.post(1);
    let f = frame(A, 0x88b5, &[10; 60]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)));
}

#[test]
fn a_host_link_reset_leaves_the_table() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).dst_mac(B).forward(1));
    esw.host[0].d.dev.rc().reset_link();
    let f = frame(B, 0x88b5, &[11; 60]);
    esw.ecpf.arrive(&f);
    assert_eq!(esw.packet_in(), None, "not a miss");
    assert_eq!(esw.counters(0), (1, f.len() as u64));
}

#[test]
fn a_rule_forwards_a_copy_to_each_vport() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).forward_each(&[0, 2, 3]));
    let f = frame(B, 0x88b5, &[13; 200]);
    assert_eq!(
        esw.host[0].send(&f),
        std::slice::from_ref(&f),
        "to the uplink"
    );
    assert_eq!(esw.host[1].recv().as_ref(), Some(&f));
    assert_eq!(esw.host[2].recv().as_ref(), Some(&f));
    assert_eq!(esw.packet_in(), None);
    assert_eq!(esw.counters(0), (1, f.len() as u64), "counted once");
}

#[test]
fn the_copies_of_a_frame_give_up_its_slot() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).forward_each(&[1, 2]));
    // More frames than the packet buffer has slots.
    for i in 0..100_u8 {
        let f = frame(B, 0x88b5, &[i; 60]);
        esw.ecpf.arrive(&f);
        for host in &mut esw.host[..2] {
            assert_eq!(host.recv().as_ref(), Some(&f), "frame {i}");
            host.post(1);
        }
    }
}

#[test]
fn a_full_queue_drops_only_its_copy() {
    // The host function's buffers, the frames held for it, and its queue.
    const ROOM: usize = common::POSTED + common::HELD + common::QDEPTH;
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).forward_each(&[1, 2]));
    let frames: Vec<_> = (0..ROOM as u8 + 3)
        .map(|i| frame(B, 0x88b5, &[i; 80]))
        .collect();
    for f in &frames {
        esw.ecpf.arrive(f);
        assert_eq!(esw.host[1].recv().as_ref(), Some(f), "the other copy");
        esw.host[1].post(1);
    }
    esw.host[0].post(frames.len());
    for f in &frames[..ROOM] {
        assert_eq!(esw.host[0].recv().as_ref(), Some(f));
    }
    assert_eq!(esw.host[0].recv(), None, "those past its queue dropped");
}

/// An ARP packet of `op` for IPv4 over Ethernet, of protocol `ptype`, from
/// 10.0.0.2 to `tip`.
fn arp(op: u16, ptype: u16, tip: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0, 1];
    p.extend(ptype.to_be_bytes());
    p.extend([6, 4]);
    p.extend(op.to_be_bytes());
    p.extend(A);
    p.extend([10, 0, 0, 2]);
    p.extend([0; 6]);
    p.extend(tip);
    p.resize(46, 0);
    frame([0xff; 6], 0x0806, &p)
}

#[test]
fn an_arp_request_is_matched_by_its_opcode_and_target() {
    const REQUEST: u16 = 1;
    let mut esw = Esw::new();
    let rule = Rule::default().ingress(1).arp(REQUEST as u8, [10, 0, 0, 1]);
    esw.install(0, &rule.forward_each(&[0, 2]));
    let request = arp(REQUEST, 0x0800, [10, 0, 0, 1]);
    assert_eq!(esw.host[0].send(&request), std::slice::from_ref(&request));
    assert_eq!(esw.host[1].recv(), Some(request));
    for (f, why) in [
        (arp(2, 0x0800, [10, 0, 0, 1]), "a reply"),
        (arp(REQUEST, 0x0800, [10, 0, 0, 3]), "another target"),
        (arp(REQUEST, 0x86dd, [10, 0, 0, 1]), "not for IPv4"),
    ] {
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)), "{why} misses");
    }
}

/// A connection's direction from the host's PF, vport 1, to the uplink.
const FLOW: Conn = Conn {
    zone: 5,
    proto: UDP,
    src: ([10, 0, 0, 2], 4000),
    dst: ([10, 0, 0, 1], 53),
};

impl Esw {
    /// A conntrack pipeline, as OVS's offloaded: chain 0 takes IPv4 from the
    /// host's PF and the uplink to their connection in zone 5, and chain 1
    /// forwards each direction of an established one to the other.
    fn conntrack(&mut self) {
        let ipv4 = Rule::default().in_chain(0).flag(KEY_IPV4);
        self.install(0, &ipv4.ingress(1).ct(FLOW.zone, 1));
        self.install(1, &ipv4.ingress(0).ct(FLOW.zone, 1));
        let est = Rule::default().in_chain(1);
        let state = CT_TRK | CT_EST | CT_RPL;
        self.install(
            2,
            &est.ingress(1).ct_state(CT_TRK | CT_EST, state).forward(0),
        );
        self.install(3, &est.ingress(0).ct_state(state, state).forward(1));
    }
}

#[test]
fn an_established_connection_is_forwarded_both_ways() {
    let mut esw = Esw::new();
    esw.conntrack();
    let there = esw.connect(&FLOW, 0);
    let reply = esw.connect(&FLOW.reverse(), CT_RPL);
    let out = FLOW.frame(0);
    assert_eq!(esw.host[0].send(&out), std::slice::from_ref(&out));
    let back = FLOW.reverse().frame(0);
    esw.ecpf.arrive(&back);
    assert_eq!(esw.host[0].recv(), Some(back.clone()));
    assert_eq!(esw.packet_in(), None);
    assert_eq!(esw.counters_of(CLASS_EXACT, there), (1, out.len() as u64));
    assert_eq!(esw.counters_of(CLASS_EXACT, reply), (1, back.len() as u64));
    assert_eq!(esw.counters(0).0, 1, "the ct rule's");
    assert_eq!(esw.counters(2).0, 1, "chain 1's");
}

#[test]
fn a_frame_without_its_connection_takes_the_slow_path() {
    let mut esw = Esw::new();
    esw.conntrack();
    let other_zone = Conn { zone: 6, ..FLOW };
    esw.connect(&other_zone, 0);
    let mut deleted = FLOW;
    deleted.dst.1 = 54;
    let at = esw.connect(&deleted, 0);
    assert_eq!(esw.command(&head(CLASS_EXACT, DEL, at), 1), [OK]);
    for (conn, why) in [(FLOW, "in another zone"), (deleted, "deleted")] {
        let f = conn.frame(0);
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)), "{why}");
    }
}

#[test]
fn tcp_segments_conntrack_must_see_take_the_slow_path() {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x01;
    const RST: u8 = 0x04;
    let mut esw = Esw::new();
    esw.conntrack();
    let tcp = Conn { proto: TCP, ..FLOW };
    esw.connect(&tcp, 0);
    let ack = tcp.frame(ACK);
    assert_eq!(esw.host[0].send(&ack), std::slice::from_ref(&ack));
    for flags in [SYN, ACK | FIN, RST] {
        let f = tcp.frame(flags);
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)), "flags {flags:#x}");
    }
}

#[test]
fn a_ct_rule_after_a_connection_takes_the_slow_path() {
    let mut esw = Esw::new();
    let ipv4 = Rule::default().flag(KEY_IPV4).ingress(1);
    esw.install(0, &ipv4.in_chain(0).ct(FLOW.zone, 1));
    esw.install(1, &ipv4.in_chain(1).ct(FLOW.zone, 2));
    esw.connect(&FLOW, 0);
    let f = FLOW.frame(0);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)));
}

#[test]
fn exact_commands_the_table_cannot_carry_out_are_refused() {
    let mut esw = Esw::new();
    let set = FLOW.set(0);
    for (cmd, why) in [
        (
            head(CLASS_EXACT, DEL, params::CONNS as u16),
            "an entry past the table",
        ),
        (entry(1, &[1], ACTION_CT, 1), "a result that is no entry's"),
        (entry(1, &[1], ACTION_FORWARD, 0), "a forward to no vport"),
        (entry(1, &[1], ACTION_FORWARD, 1 << VPORTS), "a vport past the last"),
        (entry(1, &[1], 1 << 4 | ACTION_NEXT, 1), "a keyset of an entry's"),
        (set[..set.len() - 1].to_vec(), "a connection cut short"),
    ] {
        assert_eq!(esw.command(&cmd, 3), [ERR], "{why}");
    }
    assert_eq!(esw.command(&set, 2), [ERR], "no room for its entry");
}

/// Connection `i` of many, each a tuple of its own.
const fn conn(i: u16) -> Conn {
    let mut c = FLOW;
    c.src = ([10, 1, (i >> 8) as u8, i as u8], 1024 + i.wrapping_mul(7));
    c
}

#[test]
fn a_table_half_full_of_connections_has_each_found_and_counted() {
    // As many of the table's as are quick to set.
    let conns = (params::CONNS / 2).min(4096) as u16;
    let mut esw = Esw::new();
    esw.conntrack();
    let mut placed = std::collections::HashMap::new();
    for i in 0..conns {
        // Every other one its reply's, which chain 1 has no rule for here.
        if let Some(at) = esw.try_connect(&conn(i), (i % 2) as u8 * CT_RPL) {
            let had = placed.insert(at, i);
            assert_eq!(had, None, "entry {at}, given to {i} too");
        }
    }
    // At half full, of sets of four, about one in twenty has no place.
    let least = usize::from(conns) * 92 / 100;
    assert!(
        placed.len() > least,
        "{} of {conns} have a place",
        placed.len()
    );
    for (&at, &i) in placed.iter().take(200) {
        let f = conn(i).frame(0);
        let sent = esw.host[0].send(&f);
        if i % 2 == 0 {
            assert_eq!(sent, std::slice::from_ref(&f), "{i}");
        } else {
            assert!(sent.is_empty(), "{i}");
            assert_eq!(esw.packet_in().as_ref(), Some(&(1, f.clone())), "{i}");
            esw.ecpf.post(1);
        }
        assert_eq!(esw.counters_of(CLASS_EXACT, at), (1, f.len() as u64), "{i}");
    }
}

#[test]
fn a_connection_set_again_keeps_its_entry() {
    let mut esw = Esw::new();
    esw.conntrack();
    let at = esw.connect(&FLOW, 0);
    let f = FLOW.frame(0);
    esw.host[0].send(&f);
    assert_eq!(esw.counters_of(CLASS_EXACT, at).0, 1);
    assert_eq!(esw.connect(&FLOW, 0), at);
    assert_eq!(esw.counters_of(CLASS_EXACT, at), (0, 0), "cleared");
}

#[test]
fn a_full_set_refuses_a_connection_until_one_of_its_goes() {
    /// The connections of a set, whose entries are in a row.
    const WAYS: usize = 4;
    let mut esw = Esw::new();
    let mut sets = std::collections::HashMap::<_, Vec<_>>::new();
    let refused = (0..)
        .map(conn)
        .find(|c| match esw.try_connect(c, 0) {
            Some(at) => {
                sets.entry(usize::from(at) / WAYS).or_default().push(at);
                false
            }
            None => true,
        })
        .unwrap();
    // Its set is one of those full: that of the one it has a place in once
    // one of its goes.
    let full = sets.values().filter(|s| s.len() == WAYS);
    let place = full.into_iter().find_map(|set| {
        assert_eq!(esw.command(&head(CLASS_EXACT, DEL, set[2]), 1), [OK]);
        esw.try_connect(&refused, 0).map(|at| (at, set[2]))
    });
    let (at, went) = place.expect("a place once its set has room");
    assert_eq!(at, went, "that of the one that went");
}

#[test]
fn a_reset_of_the_eswitch_manager_empties_the_connection_table() {
    let mut esw = Esw::new();
    esw.conntrack();
    esw.connect(&FLOW, 0);
    esw.reset_ecpf();
    esw.conntrack();
    let f = FLOW.frame(0);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)));
}

/// A row of the parser's program, as `dpu0_ctrl` lays it out.
#[derive(Clone, Copy, Debug, Default)]
struct Row {
    flags: u8,
    state: u8,
    next: u8,
    advance: u8,
    value: [u8; 4],
    mask: [u8; 4],
    need: u8,
    mark: u8,
    key_flags: [u8; 2],
    sel: [u8; 4],
    /// Each from the header's byte, to the key's, and its length.
    fields: [(u8, u8, u8); 4],
}

impl Row {
    fn set(&self, index: u16) -> Vec<u8> {
        let mut cmd = head(CLASS_PARSER, SET, index);
        cmd.extend([self.flags, self.state, self.next, self.advance]);
        cmd.extend(self.value);
        cmd.extend(self.mask);
        cmd.extend([self.need, self.mark]);
        cmd.extend(self.key_flags);
        cmd.extend(self.sel);
        cmd.extend(self.fields.iter().flat_map(|&(src, dst, len)| [src, dst, len]));
        cmd
    }
}

/// `KEY_FLAGS2`'s flag of `VLAN_PROGRAM`, and where its key has the tag.
const KEY_VLAN: u8 = 1 << 0;
const KEY_TCI: usize = KEY_ETHERTYPE;

/// A program for what the parser has none for from reset: UDP over IPv4,
/// with its options, in a VLAN.
const VLAN_PROGRAM: [Row; 4] = {
    const NONE: Row = Row {
        flags: 0,
        state: 0,
        next: 0,
        advance: 0,
        value: [0; 4],
        mask: [0; 4],
        need: 0,
        mark: 0,
        key_flags: [0; 2],
        sel: [0; 4],
        fields: [(0, 0, 0); 4],
    };
    const F: u8 = 0xff;
    [
        Row {
            next: 1,
            advance: 14,
            value: [0x81, 0, 0, 0],
            mask: [F, F, 0, 0],
            need: 18,
            key_flags: [0, KEY_VLAN],
            sel: [2, 3, 0, 0],
            fields: [(0, KEY_DST_MAC as u8, 12), (0, 0, 0), (0, 0, 0), (0, 0, 0)],
            ..NONE
        },
        Row {
            state: 1,
            next: 2,
            advance: 4,
            value: [0x08, 0, 0, 0],
            mask: [F, F, 0, 0],
            need: 24,
            key_flags: [KEY_IPV4, 0],
            sel: [9, 0, 0, 0],
            fields: [(0, KEY_TCI as u8, 2), (0, 0, 0), (0, 0, 0), (0, 0, 0)],
            ..NONE
        },
        Row {
            flags: ROW_IHL,
            state: 2,
            next: 3,
            value: [UDP, 0, 0, 0],
            mask: [F, 0, 0, 0],
            need: 20,
            fields: [
                (9, KEY_IP_PROTO as u8, 1),
                (12, KEY_IP_SRC as u8, 8),
                (0, 0, 0),
                (0, 0, 0),
            ],
            ..NONE
        },
        Row {
            flags: ROW_DONE,
            state: 3,
            need: 4,
            key_flags: [KEY_L4, 0],
            fields: [(0, KEY_SRC_PORT as u8, 4), (0, 0, 0), (0, 0, 0), (0, 0, 0)],
            ..NONE
        },
    ]
};

/// The first header's bytes that `VLAN_PROGRAM` matches: its EtherType.
const VLAN_SEL: [u8; 4] = [12, 13, 0, 0];

/// `f` in VLAN `vid`.
fn tagged(f: &[u8], vid: u16) -> Vec<u8> {
    [&f[..12], &[0x81, 0], &vid.to_be_bytes(), &f[12..]].concat()
}

fn commit(sel: [u8; 4]) -> Vec<u8> {
    let mut cmd = head(CLASS_PARSER, COMMIT, 0);
    cmd.extend(sel);
    cmd
}

impl Esw {
    /// Writes `rows` to the program not in use, and none past them.
    fn write_program(&mut self, rows: &[Row]) {
        for i in 0..params::PARSE_ROWS as u16 {
            let cmd = rows
                .get(usize::from(i))
                .map_or_else(|| head(CLASS_PARSER, DEL, i), |r| r.set(i));
            assert_eq!(self.command(&cmd, 1), [OK], "row {i}");
        }
    }

    fn commit(&mut self, sel: [u8; 4]) {
        assert_eq!(self.command(&commit(sel), 1), [OK]);
    }
}

#[test]
fn a_program_loaded_parses_headers_of_its_own() {
    let mut esw = Esw::new();
    let to_dns = Rule::default()
        .ingress(1)
        .flag(KEY_IPV4 | KEY_L4)
        .field(KEY_FLAGS2, &[KEY_VLAN])
        .field(KEY_TCI, &7_u16.to_be_bytes())
        .field(KEY_IP_DST, &[10, 0, 0, 1])
        .field(KEY_DST_PORT, &53_u16.to_be_bytes());
    esw.install(0, &to_dns.forward(0));
    // IPv4's options put the ports 4 and 8 bytes further on.
    let in_vlan = |options, vid| tagged(&udp_with([10, 0, 0, 1], 53, options, 0), vid);
    let hits = [in_vlan(0, 7), in_vlan(1, 7), in_vlan(2, 7)];
    let misses = [
        in_vlan(1, 8),
        tagged(&udp_with([10, 0, 0, 1], 54, 1, 0), 7),
        udp([10, 0, 0, 1], 53),
    ];

    esw.write_program(&VLAN_PROGRAM);
    assert!(esw.host[0].send(&hits[0]).is_empty(), "before its commit");
    assert_eq!(esw.packet_in(), Some((1, hits[0].clone())));

    esw.commit(VLAN_SEL);
    for f in &hits {
        assert_eq!(esw.host[0].send(f), std::slice::from_ref(f));
    }
    for f in misses {
        esw.ecpf.post(1);
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)));
    }
    assert_eq!(esw.counters(0).0, hits.len() as u64);
}

/// The program put out of use is whole, to go back to.
#[test]
fn a_commit_swaps_the_programs() {
    let mut esw = Esw::new();
    let dns = Rule::default().ingress(1).dst_port(53);
    esw.install(0, &dns.field(KEY_FLAGS2, &[KEY_VLAN]).forward(0));
    esw.install(1, &dns.field(KEY_FLAGS2, &[0]).forward(2));
    let plain = udp([10, 0, 0, 1], 53);
    let vlan = tagged(&plain, 7);
    esw.write_program(&VLAN_PROGRAM);
    // From reset, the parser's EtherType is at bytes 12 and 13, and IPv4's
    // version and ARP's hardware type at 14 and 15.
    for sel in [VLAN_SEL, [12, 13, 14, 15], VLAN_SEL, [12, 13, 14, 15]] {
        esw.commit(sel);
        let (hit, miss) = if sel == VLAN_SEL {
            (&vlan, &plain)
        } else {
            (&plain, &vlan)
        };
        let out = esw.host[0].send(hit);
        if sel == VLAN_SEL {
            assert_eq!(out, std::slice::from_ref(hit));
        } else {
            assert!(out.is_empty());
            assert_eq!(esw.host[1].recv().as_ref(), Some(hit));
            esw.host[1].post(1);
        }
        assert!(esw.host[0].send(miss).is_empty());
        assert_eq!(esw.packet_in(), Some((1, miss.clone())));
        esw.ecpf.post(1);
    }
}

#[test]
fn a_reset_of_the_eswitch_manager_restores_the_parsers_program() {
    let mut esw = Esw::new();
    esw.write_program(&VLAN_PROGRAM);
    esw.commit(VLAN_SEL);
    esw.reset_ecpf();
    esw.install(0, &Rule::default().ingress(1).dst_port(53).forward(0));
    let f = udp([10, 0, 0, 1], 53);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f));
}

#[test]
fn parser_commands_that_cannot_be_carried_out_are_refused() {
    let mut esw = Esw::new();
    let row = VLAN_PROGRAM[0];
    let set = row.set(0);
    let with = |at: usize, value: u8| {
        let mut cmd = set.clone();
        cmd[at] = value;
        cmd
    };
    for (cmd, why) in [
        (row.set(params::PARSE_ROWS as u16), "a row past the program"),
        (with(4, 1 << 3), "a flag unknown"),
        (with(5, 16), "a state past the last"),
        (with(6, 16), "a next state past the last"),
        (with(7, 64), "an advance past the first beat"),
        (with(16, 65), "a need past the first beat"),
        (with(20, 32), "a byte to match past the window"),
        (with(24, 21), "a field past the window"),
        (with(25, KEY_LEN as u8 - 11), "a field past the key"),
        (with(26, 33), "a field longer than the window"),
        (set[..set.len() - 1].to_vec(), "a row cut short"),
        (head(CLASS_PARSER, READ, 0), "a read"),
        (commit([12, 32, 0, 0]), "a first byte past the window"),
        (commit(VLAN_SEL)[..7].to_vec(), "a commit cut short"),
    ] {
        assert_eq!(esw.command(&cmd, COUNTERS_LEN + 1), [ERR], "{why}");
    }
    // None of them was carried out.
    esw.install(0, &Rule::default().ingress(1).dst_port(53).forward(0));
    let f = udp([10, 0, 0, 1], 53);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f));
}

/// Each frame is parsed by one program or the other, whole, wherever among
/// them a commit comes.
#[test]
fn a_commit_amid_frames_loses_and_mixes_none() {
    const N: u64 = 60;
    let mut both = 0;
    for at in (0..1200).step_by(100) {
        let mut esw = Esw::new();
        // The tagged frame, as each program has it.
        let ours = Rule::default().field(KEY_FLAGS2, &[KEY_VLAN]);
        let ours = ours.field(KEY_TCI, &7_u16.to_be_bytes()).dst_port(53);
        let first = Rule::default().field(KEY_FLAGS2, &[0]).ethertype(0x8100);
        esw.install(0, &ours.forward(0));
        esw.install(1, &first.flags(0, KEY_IPV4 | KEY_L4).forward(0));
        esw.write_program(&VLAN_PROGRAM);

        let f = tagged(&udp([10, 0, 0, 1], 53), 7);
        common::add_frames(&mut esw.host[0], &[], &vec![f.clone(); N as usize]);
        let go = common::doorbell(&mut esw.host[0], TXQ);
        let ack = esw.ecpf.d.buffer(1, true);
        let cmd = esw.ecpf.d.data(&commit(VLAN_SEL), 0);
        esw.ecpf.d.add(CTRLQ, &[cmd, ack]);
        let swap = common::doorbell(&mut esw.ecpf, CTRLQ);
        esw.host[0].d.dev.rc().queue(&go);
        esw.host[0].d.dev.rc().run_for(at);
        esw.ecpf.d.dev.rc().queue(&swap);
        esw.ecpf.d.dev.rc().run();

        assert_eq!(esw.ecpf.d.mem(ack.addr, 1), [OK]);
        esw.ecpf.d.drain(CTRLQ);
        let sent = esw.host[0].d.dev.sent();
        assert!(sent == vec![f; N as usize], "at {at}: {} sent", sent.len());
        assert_eq!(esw.packet_in(), None, "at {at}");
        let (new, old) = (esw.counters(0).0, esw.counters(1).0);
        assert_eq!(new + old, N, "at {at}");
        both += u32::from(new > 0 && old > 0);
    }
    assert!(both > 2, "{both} commits came amid the frames");
}

/// UDP over IPv6, whose addresses take a key of 64 bytes: each is 16 of them.
#[test]
fn a_wide_key_holds_ipv6_addresses() {
    const KEY_IP6_SRC: usize = 32;
    const KEY_IP6_DST: usize = 48;
    const KEY_IP6: u8 = 1 << 1;
    if KEY_LEN < 64 {
        return;
    }
    let row = Row::default();
    let program = [
        Row {
            next: 1,
            advance: 14,
            value: [0x86, 0xdd, 0, 0],
            mask: [0xff, 0xff, 0, 0],
            need: 54,
            key_flags: [0, KEY_IP6],
            sel: [6, 0, 0, 0],
            fields: [(0, KEY_DST_MAC as u8, 14), (0, 0, 0), (0, 0, 0), (0, 0, 0)],
            ..row
        },
        // Its destination is past the window: another row's, from its source's end.
        Row {
            state: 1,
            next: 2,
            advance: 24,
            value: [UDP, 0, 0, 0],
            mask: [0xff, 0, 0, 0],
            fields: [
                (6, KEY_IP_PROTO as u8, 1),
                (8, KEY_IP6_SRC as u8, 16),
                (0, 0, 0),
                (0, 0, 0),
            ],
            ..row
        },
        Row {
            flags: ROW_DONE,
            state: 2,
            need: 20,
            fields: [
                (0, KEY_IP6_DST as u8, 16),
                (16, KEY_SRC_PORT as u8, 4),
                (0, 0, 0),
                (0, 0, 0),
            ],
            ..row
        },
    ];
    let addr = |last: u8| {
        let mut a = [0; 16];
        a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        a[15] = last;
        a
    };
    let udp6 = |src: u8, dst: u8, port: u16| {
        let mut ip = vec![0x60, 0, 0, 0, 0, 16, UDP, 64];
        ip.extend(addr(src));
        ip.extend(addr(dst));
        ip.extend(4000_u16.to_be_bytes());
        ip.extend(port.to_be_bytes());
        ip.extend([0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        frame(A, 0x86dd, &ip)
    };
    let mut esw = Esw::new();
    esw.write_program(&program);
    esw.commit([12, 13, 0, 0]);
    let rule = Rule::default()
        .ingress(1)
        .field(KEY_FLAGS2, &[KEY_IP6])
        .field(KEY_IP6_SRC, &addr(1))
        .field(KEY_IP6_DST, &addr(2))
        .field(KEY_DST_PORT, &53_u16.to_be_bytes());
    esw.install(0, &rule.forward(0));
    let hit = udp6(1, 2, 53);
    assert_eq!(esw.host[0].send(&hit), std::slice::from_ref(&hit));
    for (f, why) in [
        (udp6(3, 2, 53), "another source"),
        (udp6(1, 3, 53), "another destination"),
        (udp6(1, 2, 54), "another port"),
    ] {
        assert!(esw.host[0].send(&f).is_empty(), "{why}");
        assert_eq!(esw.packet_in(), Some((1, f)), "{why}");
    }
}

/// A P4 program's parser, as `p4/dpu0-p4c` compiled it: its image, and where
/// a key has each field that its tables match.
struct P4 {
    image: &'static [u8],
    key: &'static str,
}

const P4_VLAN: P4 = P4 {
    image: include_bytes!("../p4/vlan.p4b"),
    key: include_str!("../p4/vlan.key"),
};
const P4_SWITCH: P4 = P4 {
    image: include_bytes!("../p4/switch.p4b"),
    key: include_str!("../p4/switch.key"),
};
const P4_ROUTER: P4 = P4 {
    image: include_bytes!("../p4/router.p4b"),
    key: include_str!("../p4/router.key"),
};
const P4_IPV6: P4 = P4 {
    image: include_bytes!("../p4/ipv6.p4b"),
    key: include_str!("../p4/ipv6.key"),
};

impl P4 {
    const HEAD: usize = 52;
    const ROW: usize = 32;

    fn u16(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.image[at], self.image[at + 1]])
    }

    /// Loads it, as the driver does.
    fn load(&self, esw: &mut Esw) {
        assert_eq!(&self.image[..4], b"DPU0");
        let (rows, rest) = self.image[Self::HEAD..].split_at(Self::ROW * usize::from(self.u16(6)));
        for (i, row) in (0..).zip(rows.chunks(Self::ROW)) {
            let cmd = [&head(CLASS_PARSER, SET, i), row].concat();
            assert_eq!(esw.command(&cmd, 1), [OK], "row {i}");
        }
        for i in self.u16(6)..params::PARSE_ROWS as u16 {
            assert_eq!(esw.command(&head(CLASS_PARSER, DEL, i), 1), [OK]);
        }
        let (key, exact) = (usize::from(self.u16(8)), usize::from(self.u16(48)));
        let (keysets, rules) = rest.split_at(2 * exact * usize::from(KEYSETS - 1));
        for i in 1..KEYSETS {
            let picks = &keysets[2 * exact * usize::from(i - 1)..];
            let picks: Vec<_> = (0..exact).map(|b| (picks[b], picks[exact + b])).collect();
            assert_eq!(esw.command(&keyset(i, &picks), 1), [OK], "keyset {i}");
        }
        esw.commit(self.image[12..16].try_into().unwrap());
        // Its own rules, after every other.
        let rules = rules.chunks(48 + 2 * key).rev();
        assert_eq!(rules.len(), usize::from(self.u16(50)));
        for (i, r) in (1..).zip(rules) {
            let mut rule = Rule { action: r[0], chain: r[1], ..Rule::default() };
            rule.vports = u16::from_le_bytes([r[2], r[3]]);
            if r[4..48] != [0; 44] {
                let edit = params::EDITS as u16 - i;
                let cmd = [&head(CLASS_EDIT, SET, edit), &r[4..48]].concat();
                assert_eq!(esw.command(&cmd, 1), [OK], "its edit");
                rule = rule.edited(edit);
            }
            rule.key[..key].copy_from_slice(&r[48..48 + key]);
            rule.mask[..key].copy_from_slice(&r[48 + key..]);
            esw.install(params::ENTRIES as u16 - i, &rule);
        }
    }

    /// `rule`, of frames whose field `name` is `value`, right-aligned.
    fn field(&self, mut rule: Rule, name: &str, value: &[u8]) -> Rule {
        let line = self.key.lines().find(|l| l.split(' ').next() == Some(name));
        let line = line.unwrap_or_else(|| panic!("no {name} in the key"));
        let n: Vec<usize> = line.split(' ').skip(1).map(|n| n.parse().unwrap()).collect();
        let first = 8 * n[0] + n[1];
        for i in 0..n[2] {
            let (at, from) = (first + n[2] - 1 - i, value.len() * 8 - 1 - i);
            let one = 0x80 >> (at % 8);
            rule.mask[at / 8] |= one;
            if value[from / 8] & (0x80 >> (from % 8)) != 0 {
                rule.key[at / 8] |= one;
            }
        }
        rule
    }
}

#[test]
fn a_p4_program_parses_vlans_and_options() {
    let mut esw = Esw::new();
    P4_VLAN.load(&mut esw);
    let mut rule = Rule::default().ingress(1);
    for (name, value) in [
        ("vlan.isValid()", &[1][..]),
        ("vlan.vid", &7_u16.to_be_bytes()),
        ("ipv4.isValid()", &[1]),
        ("ipv4.proto", &[UDP]),
        ("ipv4.dst", &[10, 0, 0, 1]),
        ("ports.isValid()", &[1]),
        ("ports.dst", &53_u16.to_be_bytes()),
    ] {
        rule = P4_VLAN.field(rule, name, value);
    }
    esw.install(0, &rule.forward(0));
    let to_dns = P4_VLAN.field(Rule::default(), "vlan.isValid()", &[0]);
    esw.install(1, &P4_VLAN.field(to_dns, "ports.dst", &[0, 53]).forward(2));

    let dns = |options, frag| udp_with([10, 0, 0, 1], 53, options, frag);
    // A tag's priority is no part of its VLAN.
    for f in [tagged(&dns(0, 0), 7), tagged(&dns(2, 0), 7), tagged(&dns(1, 0), 0xe007)] {
        assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f));
    }
    assert!(esw.host[0].send(&dns(1, 0)).is_empty());
    assert_eq!(esw.host[1].recv(), Some(dns(1, 0)));
    // Another VLAN, port, and a fragment past the first.
    let other = udp([10, 0, 0, 1], 54);
    for f in [tagged(&dns(0, 0), 8), tagged(&other, 7), other, tagged(&dns(0, 5), 7)] {
        assert!(esw.host[0].send(&f).is_empty());
    }
    assert_eq!((esw.counters(0).0, esw.counters(1).0), (3, 1));
    // Its table's default drops them, the last of its rules.
    assert_eq!(esw.counters(params::ENTRIES as u16 - 1).0, 4);
    assert_eq!(esw.packet_in(), None);
}

#[test]
fn a_p4_program_parses_ipv6_addresses() {
    if KEY_LEN < usize::from(P4_IPV6.u16(8)) {
        return;
    }
    let (src, dst): ([u8; 16], [u8; 16]) = (
        std::array::from_fn(|i| 0x20 + i as u8),
        std::array::from_fn(|i| 0x40 + i as u8),
    );
    let mut esw = Esw::new();
    P4_IPV6.load(&mut esw);
    let mut rule = P4_IPV6.field(Rule::default(), "ipv6.src", &src);
    for (name, value) in [("ipv6.dst", &dst[..]), ("ipv6.next", &[UDP]), ("ports.dst", &[0, 53])] {
        rule = P4_IPV6.field(rule, name, value);
    }
    esw.install(0, &rule.forward(0));
    let udp6 = |src: &[u8], dst: &[u8], port: u8| {
        let ip = [&[0x60, 0, 0, 0, 0, 8, UDP, 64], src, dst].concat();
        frame([2; 6], 0x86dd, &[&ip[..], &[0x12, 0x34, 0, port, 0, 8, 0, 0]].concat())
    };
    let hit = udp6(&src, &dst, 53);
    assert_eq!(esw.host[0].send(&hit), std::slice::from_ref(&hit));
    let mut last = dst;
    last[15] ^= 1;
    for f in [udp6(&dst, &src, 53), udp6(&src, &last, 53), udp6(&src, &dst, 54)] {
        assert!(esw.host[0].send(&f).is_empty());
    }
    assert_eq!(esw.counters(params::ENTRIES as u16 - 1).0, 3, "its table's default");
    assert_eq!(esw.packet_in(), None);
}

/// The command that has keyset `index` pick these bytes of the key, and these
/// bits of each.
fn keyset(index: u16, picks: &[(u8, u8)]) -> Vec<u8> {
    let mut cmd = head(CLASS_KEYSET, SET, index);
    cmd.resize(4 + 2 * EXACT_LEN, 0);
    for (i, &(from, mask)) in picks.iter().enumerate() {
        (cmd[4 + i], cmd[4 + EXACT_LEN + i]) = (from, mask);
    }
    cmd
}

/// Table 7 of the exact table is of destination MAC addresses and VLANs.
#[test]
fn an_exact_entry_forwards_drops_or_goes_on() {
    let mut esw = Esw::new();
    let (dst, tci) = (KEY_DST_MAC as u8, KEY_TCI as u8);
    esw.write_program(&VLAN_PROGRAM);
    // Its bytes in an order of their own, and a VLAN without its priority.
    let mut by = vec![(tci + 1, 0xff), (tci, 0x0f)];
    by.extend((dst..dst + 6).map(|b| (b, 0xff)));
    assert_eq!(esw.command(&keyset(1, &by), 1), [OK]);
    esw.commit(VLAN_SEL);

    esw.install(0, &Rule::default().in_chain(0).ingress(1).exact(1, 7, 3));
    let after = |state| Rule::default().in_chain(3).ct_state(state, 0xff);
    esw.install(1, &after(0x5a).forward(2));
    esw.install(2, &after(0).forward(3));
    let mac = |i: u8| [2, 0, 0, 0, 0, i];
    let mut set = |table, i, vid, action, data| {
        let value = [&[vid, 0], &mac(i)[..]].concat();
        let out = esw.command(&entry(table, &value, action, data), 3);
        assert_eq!(out[2..], [OK]);
        u16::from_le_bytes([out[0], out[1]])
    };
    let forwards = set(7, 1, 7, ACTION_FORWARD, 1 << 0 | 1 << 2);
    let drops = set(7, 2, 7, ACTION_DROP, 0);
    let goes_on = set(7, 3, 7, ACTION_NEXT, 0x5a);
    let no_rule = set(7, 4, 7, ACTION_NEXT, 0x5b);
    let elsewhere = set(8, 5, 7, ACTION_DROP, 0);

    let to = |i, vid| tagged(&frame(mac(i), 0x0800, &udp([10, 0, 0, 1], 53)[14..]), vid);
    let f = to(1, 7);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f), "forwarded");
    assert_eq!(esw.host[1].recv(), Some(f.clone()), "and its copy");
    esw.host[1].post(1);
    assert!(esw.host[0].send(&to(2, 7)).is_empty(), "dropped");
    let f = to(3, 7);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.host[1].recv(), Some(f), "by its state");
    // Of another VLAN, and in another table: neither is there.
    for f in [to(1, 8), to(5, 7)] {
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.host[2].recv(), Some(f), "by a miss");
        esw.host[2].post(1);
    }
    assert_eq!(esw.packet_in(), None);
    let f = to(1, 0xe007);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f), "by any priority");
    assert_eq!(esw.host[1].recv(), Some(f));
    let f = to(4, 7);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)), "no rule of its state");

    for (at, n) in [(forwards, 2), (drops, 1), (goes_on, 1), (no_rule, 1), (elsewhere, 0)] {
        assert_eq!(esw.counters_of(CLASS_EXACT, at).0, n);
    }
    assert_eq!([0, 1, 2].map(|i| esw.counters(i).0), [7, 1, 2]);
}

#[test]
fn a_keyset_past_the_key_or_the_last_is_refused() {
    let mut esw = Esw::new();
    let set = keyset(1, &[(KEY_LEN as u8 - 1, 0xff)]);
    for (cmd, why) in [
        (keyset(KEYSETS, &[(2, 0xff)]), "a keyset past the last"),
        (keyset(1, &[(KEY_LEN as u8, 0xff)]), "a byte past the key"),
        (set[..set.len() - 1].to_vec(), "a keyset cut short"),
        (head(CLASS_KEYSET, READ, 0), "a read"),
        (head(CLASS_KEYSET, COMMIT, 0), "a commit"),
        (Rule::default().exact(KEYSETS as u8, 1, 1).set(0), "a rule by one past the last"),
    ] {
        assert_eq!(esw.command(&cmd, COUNTERS_LEN + 1), [ERR], "{why}");
    }
    assert_eq!(esw.command(&set, 1), [OK]);
    assert_eq!(esw.command(&head(CLASS_KEYSET, DEL, 1), 1), [OK]);
}

/// A frame's keysets are those of the program that parsed it, wherever among
/// the frames a commit comes: by either, it has an entry, and mixed, none.
#[test]
fn a_commit_amid_frames_swaps_the_keysets_with_the_parser() {
    const N: u64 = 60;
    let mut both = 0;
    for at in (0..1200).step_by(100) {
        let mut esw = Esw::new();
        let ours = Rule::default().in_chain(0).field(KEY_FLAGS2, &[KEY_VLAN]);
        let first = Rule::default().in_chain(0).field(KEY_FLAGS2, &[0]);
        esw.install(0, &ours.exact(1, 1, 1));
        esw.install(1, &first.exact(1, 2, 1));
        // Keyset 1 is nothing, from reset.
        assert_eq!(esw.command(&entry(1, &[0, 7], ACTION_FORWARD, 1), 3)[2..], [OK]);
        assert_eq!(esw.command(&entry(2, &[], ACTION_FORWARD, 1), 3)[2..], [OK]);
        esw.write_program(&VLAN_PROGRAM);
        let tci = KEY_TCI as u8;
        assert_eq!(esw.command(&keyset(1, &[(tci, 0xff), (tci + 1, 0xff)]), 1), [OK]);

        let f = tagged(&udp([10, 0, 0, 1], 53), 7);
        common::add_frames(&mut esw.host[0], &[], &vec![f.clone(); N as usize]);
        let go = common::doorbell(&mut esw.host[0], TXQ);
        let ack = esw.ecpf.d.buffer(1, true);
        let cmd = esw.ecpf.d.data(&commit(VLAN_SEL), 0);
        esw.ecpf.d.add(CTRLQ, &[cmd, ack]);
        let swap = common::doorbell(&mut esw.ecpf, CTRLQ);
        esw.host[0].d.dev.rc().queue(&go);
        esw.host[0].d.dev.rc().run_for(at);
        esw.ecpf.d.dev.rc().queue(&swap);
        esw.ecpf.d.dev.rc().run();

        assert_eq!(esw.ecpf.d.mem(ack.addr, 1), [OK]);
        esw.ecpf.d.drain(CTRLQ);
        let sent = esw.host[0].d.dev.sent();
        assert!(sent == vec![f; N as usize], "at {at}: {} sent", sent.len());
        let (new, old) = (esw.counters(0).0, esw.counters(1).0);
        assert_eq!(new + old, N, "at {at}");
        both += u32::from(new > 0 && old > 0);
    }
    assert!(both > 2, "{both} commits came amid the frames");
}

/// A write of an edit's, as `dpu0_ctrl` lays it out.
#[derive(Clone, Copy, Debug, Default)]
struct Op {
    copy: bool,
    add: bool,
    layer: u8,
    dst: u8,
    len: u8,
    from: u8,
    src: u8,
}

const EDIT_LEN: usize = 24;
/// The layers that the parser's program from reset has.
const L3: u8 = 1;
const L4: u8 = 2;

/// An edit: its writes, their data, and the layer whose checksum it makes up.
#[derive(Clone, Debug, Default)]
struct Edit {
    sum: Option<u8>,
    ops: [Op; 4],
    data: [u8; EDIT_LEN],
}

impl Edit {
    fn set(&self, index: u16) -> Vec<u8> {
        let mut cmd = head(CLASS_EDIT, SET, index);
        cmd.extend([u8::from(self.sum.is_some()), self.sum.unwrap_or(0), 0, 0]);
        for o in self.ops {
            let how = u8::from(o.copy) | u8::from(o.add) << 1 | o.layer << 4 | o.from << 6;
            cmd.extend([how, o.dst, o.len, o.src]);
        }
        cmd.extend(self.data);
        cmd
    }

    /// `f` as edited, whose headers start at `layers`.
    fn of(&self, f: &[u8], layers: [Option<usize>; 4]) -> Vec<u8> {
        let mut was = f.to_vec();
        was.resize(f.len().max(64), 0);
        let mut out = was.clone();
        // The 16-bit words that have writes to the checksum's layer.
        let mut summed = [false; 32];
        for o in self.ops {
            let (Some(at), Some(from)) = (
                layers[usize::from(o.layer)],
                if o.copy { layers[usize::from(o.from)] } else { Some(0) },
            ) else {
                continue;
            };
            for i in 0..usize::from(o.len) {
                let (to, src) = (at + usize::from(o.dst) + i, from + usize::from(o.src) + i);
                if to >= 64 {
                    continue;
                }
                let v = if o.copy { was[src % 64] } else { self.data[src] };
                out[to] = if o.add { was[to].wrapping_add(v) } else { v };
                summed[to / 2] |= self.sum == Some(o.layer);
            }
        }
        if let Some(at) = self.sum.and_then(|l| layers[usize::from(l)]) {
            let word = |f: &[u8], i: usize| u16::from_be_bytes([f[i], f[i + 1]]);
            let mut sum = u32::from(!word(&was, at + 10));
            for w in (0..32).filter(|&w| summed[w]) {
                sum += u32::from(word(&out, 2 * w)) + u32::from(!word(&was, 2 * w));
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            out[at + 10..at + 12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        }
        out.truncate(f.len());
        out
    }
}

/// `f`, IPv4 at byte 14, with its header's checksum right.
fn summed(mut f: Vec<u8>) -> Vec<u8> {
    f[24..26].fill(0);
    let end = 14 + 4 * usize::from(f[14] & 0xf);
    let mut sum: u32 = f[14..end]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    f[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    f
}

impl Rule {
    /// Forwards edited by `edit`: over `vports`' high half, and the chain.
    fn edited(mut self, edit: u16) -> Self {
        let [lo, hi] = edit.to_le_bytes();
        self.chain = lo;
        self.vports |= u16::from(hi) << 8;
        self
    }
}

/// A router's hop: the MAC addresses, and a TTL less one, its checksum with
/// it; by a rule and by an entry, and to every vport alike.
#[test]
fn an_edit_routes_a_frame() {
    let mut esw = Esw::new();
    assert_eq!(u64::from(esw.reg(EDITS)), params::EDITS);
    let last = params::EDITS as u16 - 1;
    let mut hop = Edit { sum: Some(L3), ..Edit::default() };
    hop.data[..6].copy_from_slice(&B);
    hop.data[6..12].copy_from_slice(&A);
    hop.data[12] = 0xff;
    hop.ops[0] = Op { len: 12, ..Op::default() };
    hop.ops[1] = Op { add: true, layer: L3, dst: 8, len: 1, src: 12, ..Op::default() };
    assert_eq!(esw.command(&hop.set(last), 1), [OK]);
    esw.install(0, &Rule::default().ingress(1).dst_port(53).forward_each(&[0, 2]).edited(last));
    esw.install(1, &Rule::default().ingress(1).dst_port(54).exact(1, 5, 9));
    let mut by_entry = entry(5, &[], ACTION_FORWARD, 1);
    by_entry[2..4].copy_from_slice(&last.to_le_bytes());
    assert_eq!(esw.command(&by_entry, 3)[2..], [OK]);

    let routed = |f: &[u8]| {
        let mut out = f.to_vec();
        out[..6].copy_from_slice(&B);
        out[6..12].copy_from_slice(&A);
        out[22] -= 1;
        summed(out)
    };
    let mut f = summed(udp([10, 0, 0, 1], 53));
    f.extend([9; 200]);
    assert_eq!(esw.host[0].send(&f), [routed(&f)], "by a rule");
    assert_eq!(esw.host[1].recv(), Some(routed(&f)), "and its copy");
    let f = summed(udp([10, 0, 0, 1], 54));
    assert_eq!(esw.host[0].send(&f), [routed(&f)], "by an entry");
    let f = summed(udp([10, 0, 0, 1], 55));
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)), "a miss, as it came");

    assert_eq!(esw.command(&head(CLASS_EDIT, DEL, last), 1), [OK]);
    let f = summed(udp([10, 0, 0, 1], 54));
    assert_eq!(esw.host[0].send(&f), [f], "by no edit, once it is deleted");
}

/// Random edits, each of frames of its own, one after another.
#[test]
fn random_edits_write_what_they_say() {
    const EDITS: usize = 40;
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = move |n: usize| {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    };
    for round in 0..8 {
        let mut esw = Esw::new();
        esw.install(0, &Rule::default().ingress(1).in_chain(0).exact(1, 1, 1));
        let last = (KEY_DST_MAC + 5) as u8;
        // By the last byte of the destination's address, the edit.
        assert_eq!(esw.command(&keyset(1, &[(last, 0xff)]), 1), [OK]);
        let edits: Vec<_> = (1..=EDITS)
            .map(|i| {
                let mut e = Edit { sum: [None, Some(L3)][below(2)], ..Edit::default() };
                e.data.fill_with(|| below(256) as u8);
                let mut taken = [false; 64 * 4];
                for o in &mut e.ops[..below(5)] {
                    let copy = below(3) == 0;
                    let len = 1 + below(if copy { 16 } else { EDIT_LEN });
                    *o = Op {
                        copy,
                        add: below(3) == 0,
                        layer: below(4) as u8,
                        dst: below(20) as u8,
                        len: len as u8,
                        from: below(3) as u8,
                        src: below(if copy { 20 } else { EDIT_LEN - len + 1 }) as u8,
                    };
                    // Of no byte twice, wherever the layers are, nor of the
                    // checksum that is made up.
                    let mut bytes: Vec<usize> = Vec::new();
                    for start in match o.layer { 0 => vec![0], L3 => vec![14], L4 => vec![34, 38], _ => vec![] } {
                        bytes.extend((0..len).map(|b| start + usize::from(o.dst) + b));
                    }
                    if bytes.iter().any(|&b| taken[b] || e.sum.is_some() && (24..26).contains(&b)) {
                        o.len = 0;
                    } else {
                        bytes.iter().for_each(|&b| taken[b] = true);
                    }
                }
                assert_eq!(esw.command(&e.set(i as u16), 1), [OK], "{e:?}");
                e
            })
            .collect();
        esw.write_program(&LAYERS_PROGRAM);
        esw.commit([12, 13, 0, 0]);
        for i in 1..=EDITS {
            let mut cmd = entry(1, &[i as u8], ACTION_FORWARD, 1);
            cmd[2] = i as u8;
            assert_eq!(esw.command(&cmd, 3)[2..], [OK]);
        }
        let (mut frames, mut want) = (Vec::new(), Vec::new());
        for _ in 0..120 {
            let i = 1 + below(EDITS);
            let options = below(2);
            let (mut f, layers) = match below(3) {
                0 => (frame(A, 0x88b5, &[below(256) as u8; 46]), [Some(0), None, None, None]),
                _ => (
                    udp_with([10, 0, below(256) as u8, 1], below(65536) as u16, options, 0),
                    [Some(0), Some(14), Some(34 + 4 * options), None],
                ),
            };
            f[5] = i as u8;
            f.extend((0..below(150)).map(|b| b as u8));
            want.push(edits[i - 1].of(&f, layers));
            frames.push(f);
        }
        common::add_frames(&mut esw.host[0], &[], &frames);
        let go = common::doorbell(&mut esw.host[0], TXQ);
        esw.host[0].d.dev.rc().queue(&go);
        esw.host[0].d.dev.rc().run();
        let sent = esw.host[0].d.dev.sent();
        assert_eq!(sent.len(), want.len(), "round {round}");
        for (i, (got, want)) in sent.iter().zip(&want).enumerate() {
            let e = &edits[usize::from(frames[i][5]) - 1];
            assert_eq!(got, want, "round {round}, frame {i}, {:?}, {e:?}", frames[i]);
        }
    }
}

/// IPv4 and its UDP, options and all, each marked as a layer, or neither.
const LAYERS_PROGRAM: [Row; 4] = {
    const NONE: Row = VLAN_PROGRAM[0];
    const F: u8 = 0xff;
    [
        Row {
            value: [0x08, 0, 0, 0],
            need: 14,
            key_flags: [0, 0],
            sel: [9, 0, 0, 0],
            mask: [F, F, 0, 0],
            ..NONE
        },
        Row { flags: ROW_DONE, value: [0; 4], mask: [0; 4], need: 14, key_flags: [0; 2], ..NONE },
        Row { state: 1, mark: L3, next: 2, ..VLAN_PROGRAM[2] },
        Row { state: 2, mark: L4, ..VLAN_PROGRAM[3] },
    ]
};

#[test]
fn an_edit_past_the_frame_or_its_data_is_refused() {
    let mut esw = Esw::new();
    let with = |op| Edit { ops: [op, Op::default(), Op::default(), Op::default()], ..Edit::default() };
    let good = with(Op { len: 24, dst: 40, ..Op::default() });
    let past = params::EDITS as u16;
    let mut to_past = entry(1, &[], ACTION_FORWARD, 1);
    to_past[2..4].copy_from_slice(&past.to_le_bytes());
    let mut dropped = entry(1, &[], ACTION_DROP, 0);
    dropped[2] = 1;
    for (cmd, why) in [
        (good.set(0), "edit 0"),
        (good.set(past), "one past the last"),
        (good.set(1)[..47].to_vec(), "one cut short"),
        (with(Op { len: 24, dst: 41, ..Op::default() }).set(1), "past the beat"),
        (with(Op { len: 24, src: 1, ..Op::default() }).set(1), "past its data"),
        (with(Op { len: 8, copy: true, src: 57, ..Op::default() }).set(1), "a copy from past it"),
        (Edit { sum: Some(4), ..Edit::default() }.set(1), "a layer past the last"),
        (head(CLASS_EDIT, READ, 1), "a read"),
        (head(CLASS_EDIT, DEL, 0), "edit 0 deleted"),
        (Rule::default().forward(0).edited(past).set(0), "a rule by one past the last"),
        (to_past, "an entry by one past the last"),
        (dropped, "an entry that drops by one"),
    ] {
        assert_eq!(esw.command(&cmd, COUNTERS_LEN + 1), [ERR], "{why}");
    }
    assert_eq!(esw.command(&good.set(1), 1), [OK]);
}

/// All three of `p4/switch.p4`'s tables: its access list, by default on to its
/// MAC addresses, number 1 in the exact table, and its groups, in chain 2.
#[test]
fn a_p4_program_switches_by_its_tables() {
    if KEY_LEN < usize::from(P4_SWITCH.u16(8)) || EXACT_LEN < usize::from(P4_SWITCH.u16(48)) {
        return;
    }
    let mut esw = Esw::new();
    P4_SWITCH.load(&mut esw);
    let acl = P4_SWITCH.field(Rule::default().in_chain(0), "ipv4.isValid()", &[1]);
    esw.install(0, &P4_SWITCH.field(acl, "ipv4.dst", &[10, 9, 9, 9]).drop());
    let group = |g, to| Rule::default().in_chain(2).ct_state(g, 0xff).forward_each(to);
    esw.install(1, &group(3, &[2, 3]));
    let mac = |i: u8| [2, 0, 0, 0, 0, i];
    // As the keyset has it: the address, then the VLAN.
    for (i, vid, action, data) in [
        (1, 0, ACTION_FORWARD, 1 << 0),
        (1, 7, ACTION_FORWARD, 1 << 2),
        (2, 0, ACTION_NEXT, 3),
    ] {
        let value = [&mac(i)[..], &[0, vid]].concat();
        assert_eq!(esw.command(&entry(1, &value, action, data), 3)[2..], [OK]);
    }
    let to = |i, ip| frame(mac(i), 0x0800, &udp(ip, 53)[14..]);
    let f = to(1, [10, 0, 0, 1]);
    assert_eq!(esw.host[0].send(&f), std::slice::from_ref(&f), "to the uplink");
    let f = tagged(&f, 0xa007);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.host[1].recv(), Some(f), "in another VLAN, by any priority");
    esw.host[1].post(1);
    let f = to(2, [10, 0, 0, 1]);
    assert!(esw.host[0].send(&f).is_empty());
    for h in [1, 2] {
        assert_eq!(esw.host[h].recv().as_ref(), Some(&f), "to a group");
    }
    assert!(esw.host[0].send(&to(1, [10, 9, 9, 9])).is_empty(), "the list drops it");
    assert_eq!(esw.packet_in(), None);
    let f = to(3, [10, 0, 0, 1]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)), "a MAC address not there");
}

/// `p4/router.p4`: a neighbour, by the exact table, and a route, by the flow
/// table after it, each with an edit of its own, as `p4/dpu0-p4ctl` has them.
#[test]
fn a_p4_program_routes() {
    let mut esw = Esw::new();
    P4_ROUTER.load(&mut esw);
    let hop = |to: [u8; 6]| {
        let mut e = Edit { sum: Some(1), ..Edit::default() };
        e.data[..6].copy_from_slice(&to);
        e.data[6..12].copy_from_slice(&A);
        e.data[12] = 0xff;
        e.ops[0] = Op { len: 12, ..Op::default() };
        e.ops[1] = Op { add: true, layer: 1, dst: 8, len: 1, src: 12, ..Op::default() };
        e
    };
    let far = [2, 0, 0, 0, 0, 0xfa];
    assert_eq!(esw.command(&hop(B).set(1), 1), [OK]);
    assert_eq!(esw.command(&hop(far).set(2), 1), [OK]);
    // The keyset has the key's bytes in order: isValid(), then the address.
    let valid = P4_ROUTER.field(Rule::default(), "ipv4.isValid()", &[1]);
    let flag = *valid.key.iter().find(|&&b| b != 0).unwrap();
    let at = |name: &str| {
        let r = P4_ROUTER.field(Rule::default(), name, &[0xff; 4]);
        r.mask.iter().position(|&m| m != 0).unwrap()
    };
    let value = if at("ipv4.isValid()") < at("ipv4.dst") {
        [flag, 10, 0, 0, 1]
    } else {
        [10, 0, 0, 1, flag]
    };
    let mut near = entry(1, &value, ACTION_FORWARD, 1);
    near[2] = 1;
    assert_eq!(esw.command(&near, 3)[2..], [OK]);
    let mut route = P4_ROUTER.field(valid.in_chain(2), "ipv4.dst", &[0; 4]);
    // Of 10.1.0.0/16.
    let dst = at("ipv4.dst");
    route.key[dst..dst + 4].copy_from_slice(&[10, 1, 0, 0]);
    route.mask[dst..dst + 4].copy_from_slice(&[0xff, 0xff, 0, 0]);
    esw.install(1, &route.forward(2).edited(2));
    let ttl = P4_ROUTER.field(Rule::default().in_chain(0), "ipv4.ttl", &[1]);
    // To the slow path: a lookup of nothing, and then in a chain of none.
    esw.install(0, &ttl.exact(0, 0xffff, 0xff));

    let routed = |f: &[u8], to: [u8; 6]| {
        let mut out = f.to_vec();
        out[..6].copy_from_slice(&to);
        out[6..12].copy_from_slice(&A);
        out[22] -= 1;
        summed(out)
    };
    for options in [0, 3] {
        let f = summed(udp_with([10, 0, 0, 1], 53, options, 0));
        assert_eq!(esw.host[0].send(&f), [routed(&f, B)], "to a neighbour");
        let f = summed(udp_with([10, 1, 2, 3], 53, options, 0));
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.host[1].recv(), Some(routed(&f, far)), "by a route");
        esw.host[1].post(1);
    }
    let mut last = udp([10, 0, 0, 1], 53);
    last[22] = 1;
    for (f, why) in [
        (summed(last), "a TTL that runs out"),
        (summed(udp([10, 2, 0, 1], 53)), "no route"),
        (frame(B, 0x86dd, &[0; 50]), "no IPv4"),
    ] {
        esw.ecpf.post(1);
        assert!(esw.host[0].send(&f).is_empty());
        assert_eq!(esw.packet_in(), Some((1, f)), "{why}");
    }
}

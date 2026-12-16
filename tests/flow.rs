//! The eSwitch's flow table: rules a frame's key is looked up in, through
//! the eSwitch manager's registers.

mod common;

use common::{Esw, HOST_FNS};
use dpu0::ecpf::regs::*;
use pci_host::{BAR0, Function};

/// A frame's key, as `dpu0_pkg` lays it out.
const KEY_LEN: usize = 4 * TABLE_KEY_COUNT as usize;
const KEY_VPORT: usize = 0;
const KEY_FLAGS: usize = 1;
const KEY_IPV4: u8 = 1 << 0;
const KEY_L4: u8 = 1 << 1;
const KEY_FRAG: u8 = 1 << 2;
const KEY_FIRST_FRAG: u8 = 1 << 3;
const KEY_DST_MAC: usize = 2;
const KEY_ETHERTYPE: usize = 14;
const KEY_IP_PROTO: usize = 16;
const KEY_IP_DST: usize = 24;
const KEY_DST_PORT: usize = 30;

const UDP: u8 = 17;

/// A rule: what of a frame's key it matches, and its action.
#[derive(Clone, Copy, Debug, Default)]
struct Rule {
    key: [u8; KEY_LEN],
    mask: [u8; KEY_LEN],
    action: u32,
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

    fn dst_port(self, port: u16) -> Self {
        self.flag(KEY_L4).field(KEY_DST_PORT, &port.to_be_bytes())
    }

    const fn forward(mut self, vport: u32) -> Self {
        self.action = TABLE_ACTION_VALID_MASK | vport;
        self
    }

    const fn drop(mut self) -> Self {
        self.action = TABLE_ACTION_VALID_MASK | TABLE_ACTION_DROP_MASK;
        self
    }
}

impl Esw {
    fn reg(&mut self, at: u64) -> u32 {
        self.ecpf.d.dev.mem_read(BAR0 + at, 0xf)
    }

    fn set_reg(&mut self, at: u64, value: u32) {
        self.ecpf.d.dev.mem_write(BAR0 + at, 0xf, value);
    }

    fn install(&mut self, index: u32, rule: &Rule) {
        self.set_reg(TABLE_INDEX, index);
        for i in 0..TABLE_KEY_COUNT as usize {
            let dw = |b: &[u8]| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
            let at = i as u64 * TABLE_KEY_STRIDE;
            self.set_reg(TABLE_KEY + at, dw(&rule.key));
            self.set_reg(TABLE_MASK + at, dw(&rule.mask));
        }
        self.set_reg(TABLE_ACTION, rule.action);
        self.set_reg(TABLE_COMMIT, 1);
    }

    /// Entry `index`'s frames and bytes.
    fn counters(&mut self, index: u32) -> (u64, u64) {
        self.set_reg(TABLE_INDEX, index);
        self.set_reg(TABLE_SNAPSHOT, 1);
        let u64_of = |lo: u32, hi: u32| u64::from(hi) << 32 | u64::from(lo);
        let packets = u64_of(self.reg(TABLE_PACKETS_LO), self.reg(TABLE_PACKETS_HI));
        let bytes = u64_of(self.reg(TABLE_BYTES_LO), self.reg(TABLE_BYTES_HI));
        (packets, bytes)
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
fn the_table_has_its_size() {
    let mut esw = Esw::new();
    let info = esw.reg(TABLE_INFO);
    assert_eq!(info & TABLE_INFO_ENTRIES_MASK, 16);
    assert_eq!(
        (info & TABLE_INFO_KEY_DWS_MASK) >> TABLE_INFO_KEY_DWS_SHIFT,
        TABLE_KEY_COUNT as u32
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
    assert_eq!(esw.ecpf.recv_on(1), None, "not to the representor");
    let miss = frame(B, 0x88b5, &[2; 50]);
    assert!(esw.host[0].send(&miss).is_empty());
    assert_eq!(esw.ecpf.recv_on(1), Some(miss), "a miss to the representor");
}

#[test]
fn a_rule_forwards_the_uplink_to_a_host_vf() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).dst_mac(B).forward(3));
    let f = frame(B, 0x88b5, &[3; 1500]);
    esw.ecpf.arrive(&f);
    assert_eq!(esw.host[2].recv(), Some(f));
    assert_eq!(esw.ecpf.recv_on(0), None);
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
    assert_eq!(esw.ecpf.recv_on(1), None);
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
    assert_eq!(esw.ecpf.recv_on(0), Some(outside));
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
        assert_eq!(esw.ecpf.recv_on(1), Some(f), "{why} misses");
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
fn a_rule_committed_again_replaces_it_and_its_counters() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).drop());
    let f = frame(A, 0x88b5, &[6; 70]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.counters(0).0, 1);
    esw.install(0, &Rule::default().ingress(1));
    assert_eq!(esw.counters(0), (0, 0));
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.ecpf.recv_on(1), Some(f), "an invalid rule misses");
}

#[test]
fn a_rule_to_a_vport_past_the_last_drops() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).forward(1 + HOST_FNS as u32));
    esw.ecpf.arrive(&frame(A, 0x88b5, &[7; 60]));
    assert_eq!(esw.ecpf.recv_on(0), None);
    for host in &mut esw.host {
        assert_eq!(host.recv(), None);
    }
    assert_eq!(esw.counters(0).0, 1);
}

#[test]
fn the_host_and_a_representor_share_the_uplink() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).forward(0));
    let (from_host, from_rep) = (frame(A, 0x88b5, &[8; 300]), frame(B, 0x88b5, &[9; 300]));
    let sent = [esw.host[0].send(&from_host), esw.ecpf.send_on(0, &from_rep)].concat();
    assert_eq!(sent, [from_host, from_rep]);
}

#[test]
fn a_reset_of_the_eswitch_manager_empties_the_table() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(1).drop());
    esw.ecpf.d.restart();
    for v in 0..common::VPORTS {
        esw.ecpf.post_on(v, 1);
    }
    let f = frame(A, 0x88b5, &[10; 60]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.ecpf.recv_on(1), Some(f));
}

#[test]
fn a_host_link_reset_leaves_the_table() {
    let mut esw = Esw::new();
    esw.install(0, &Rule::default().ingress(0).dst_mac(B).forward(1));
    esw.host[0].d.dev.rc().reset_link();
    let f = frame(B, 0x88b5, &[11; 60]);
    esw.ecpf.arrive(&f);
    assert_eq!(esw.ecpf.recv_on(0), None, "not a miss");
    assert_eq!(esw.counters(0), (1, f.len() as u64));
}

//! The eSwitch's flow table: rules a frame's key is looked up in, written
//! by commands on the eSwitch manager's controlq.

mod common;

use common::{Esw, VPORTS};
use dpu0::ecpf::regs::*;
use virtio_bindings::virtio_net::{VIRTIO_NET_ERR, VIRTIO_NET_OK};

/// The eSwitch manager's controlq, after its queue pair.
const CTRLQ: u16 = 2;

/// A command, as `dpu0_ctrl` lays it out.
const CLASS_TABLE: u8 = 0;
const TABLE_SET: u8 = 0;
const TABLE_DEL: u8 = 1;
const TABLE_READ: u8 = 2;
const ACTION_FORWARD: u8 = 0;
const ACTION_DROP: u8 = 1;
/// `TABLE_READ`'s result: frames and bytes.
const COUNTERS_LEN: usize = 16;

/// A frame's key, as `dpu0_pkg` lays it out.
const KEY_LEN: usize = 32;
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
const KEY_IP_DST: usize = 24;
const KEY_DST_PORT: usize = 30;

const UDP: u8 = 17;

/// A rule: what of a frame's key it matches, and its action.
#[derive(Clone, Copy, Debug, Default)]
struct Rule {
    key: [u8; KEY_LEN],
    mask: [u8; KEY_LEN],
    action: u8,
    vports: u16,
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

    /// The `TABLE_SET` command that puts it in entry `index`.
    fn set(&self, index: u16) -> Vec<u8> {
        let mut cmd = head(TABLE_SET, index);
        cmd.extend([self.action, 0]);
        cmd.extend(self.vports.to_le_bytes());
        cmd.extend(self.key);
        cmd.extend(self.mask);
        cmd
    }
}

/// A command's class, command and entry.
fn head(command: u8, index: u16) -> Vec<u8> {
    let [lo, hi] = index.to_le_bytes();
    vec![CLASS_TABLE, command, lo, hi]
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
        assert_eq!(self.command(&head(TABLE_DEL, index), 1), [OK]);
    }

    /// Entry `index`'s frames and bytes.
    fn counters(&mut self, index: u16) -> (u64, u64) {
        let r = self.command(&head(TABLE_READ, index), COUNTERS_LEN + 1);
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
fn the_table_has_its_size() {
    let mut esw = Esw::new();
    assert_eq!(esw.reg(ENTRIES), 16);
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
    let mut bad_class = head(TABLE_DEL, 0);
    bad_class[0] = 1;
    let mut bad_action = rule.set(0);
    bad_action[4] = 2;
    let set = rule.set(0);
    for (cmd, why) in [
        (rule.set(16), "an entry past the table"),
        (rule.forward(VPORTS).set(0), "a vport past the last"),
        (rule.forward_each(&[]).set(0), "a forward to no vport"),
        (bad_action, "an action unknown"),
        (bad_class, "a class unknown"),
        (head(3, 0), "a command unknown"),
        (set[..set.len() - 1].to_vec(), "a rule cut short"),
        (head(TABLE_DEL, 0)[..3].to_vec(), "a command cut short"),
    ] {
        assert_eq!(esw.command(&cmd, 1), [ERR], "{why}");
    }
    assert_eq!(
        esw.command(&head(TABLE_READ, 0), COUNTERS_LEN),
        [ERR],
        "no room for the counters"
    );
    assert_eq!(esw.command(&rule.set(0), 0), [], "no room for the ack");
    let f = frame(A, 0x88b5, &[12; 60]);
    assert!(esw.host[0].send(&f).is_empty());
    assert_eq!(esw.packet_in(), Some((1, f)), "no rule set");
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
    // The host function's buffers, the frame it holds, and its queue.
    const ROOM: usize = common::POSTED + 1 + 8;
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

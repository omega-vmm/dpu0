//! The eSwitch with no rules: each frame from a vport goes to the CPU port,
//! a packet-in tagged with its vport, and each packet-out goes out the
//! vport its tag names.

mod common;

use common::{Esw, HOST_FNS, POSTED, VPORTS};
use dpu0::ecpf::regs::{VPORTS as VPORTS_REG, VPORTS_VPORTS_MASK};
use pci_host::pattern;

#[test]
fn the_eswitch_manager_has_a_queue_pair_and_counts_the_vports() {
    let mut esw = Esw::new();
    assert_eq!(esw.ecpf.d.vqs.len(), 2);
    assert_eq!(esw.reg(VPORTS_REG) & VPORTS_VPORTS_MASK, u32::from(VPORTS));
}

#[test]
fn a_host_function_sends_a_packet_in() {
    let mut esw = Esw::new();
    for f in 0..HOST_FNS {
        let frame = pattern(f as u64, 60 + f);
        assert!(esw.host[f].send(&frame).is_empty(), "not on the wire");
        assert_eq!(esw.packet_in(), Some((1 + f as u16, frame)));
        assert_eq!(esw.packet_in(), None, "once");
    }
}

#[test]
fn a_packet_out_goes_out_its_vport() {
    let mut esw = Esw::new();
    let frame = pattern(10, 100);
    assert_eq!(
        esw.packet_out(0, &frame),
        std::slice::from_ref(&frame),
        "on the wire"
    );
    for f in 0..HOST_FNS {
        let frame = pattern(11 + f as u64, 64);
        assert!(
            esw.packet_out(1 + f as u16, &frame).is_empty(),
            "not on the wire"
        );
        assert_eq!(esw.host[f].recv(), Some(frame), "to host function {f}");
    }
}

#[test]
fn a_packet_out_to_no_vport_is_dropped() {
    let mut esw = Esw::new();
    for vport in [VPORTS, 0x100] {
        assert!(esw.packet_out(vport, &pattern(12, 80)).is_empty());
        for (f, host) in esw.host.iter_mut().enumerate() {
            assert_eq!(host.recv(), None, "to host function {f}");
        }
    }
    let frame = pattern(13, 80);
    assert_eq!(esw.packet_out(0, &frame), [frame], "the next goes out");
}

#[test]
fn the_uplink_sends_a_packet_in() {
    let mut esw = Esw::new();
    let frame = pattern(20, 1514);
    esw.ecpf.arrive(&frame);
    assert_eq!(esw.packet_in(), Some((0, frame)));
    for (f, host) in esw.host.iter_mut().enumerate() {
        assert_eq!(host.recv(), None, "to host function {f}");
    }
}

#[test]
fn frames_from_the_host_and_the_uplink_are_both_packet_ins() {
    let mut esw = Esw::new();
    let (up, down) = (pattern(30, 200), pattern(31, 300));
    esw.ecpf.d.dev.rc().eth().push(up.clone());
    assert!(esw.host[0].send(&down).is_empty());
    assert_eq!(esw.packet_in(), Some((0, up)));
    assert_eq!(esw.packet_in(), Some((1, down)));
}

#[test]
fn a_frame_waiting_for_a_buffer_holds_up_no_other_function() {
    let mut esw = Esw::new();
    let frames: Vec<_> = (0..=POSTED as u64).map(|i| pattern(40 + i, 80)).collect();
    for frame in &frames {
        assert!(esw.packet_out(3, frame).is_empty());
    }
    let other = pattern(49, 90);
    assert!(esw.packet_out(1, &other).is_empty());
    assert_eq!(esw.host[0].recv(), Some(other));
    for frame in &frames[..POSTED] {
        assert_eq!(esw.host[2].recv().as_ref(), Some(frame));
    }
    assert_eq!(esw.host[2].recv(), None, "the last waits");
    esw.host[2].post(1);
    assert_eq!(
        esw.host[2].recv().as_ref(),
        frames.last(),
        "until a buffer comes"
    );
}

#[test]
fn a_cpu_port_without_buffers_holds_up_no_packet_out() {
    let mut esw = Esw::new();
    let frames: Vec<_> = (0..=POSTED as u64).map(|i| pattern(60 + i, 80)).collect();
    for frame in &frames {
        assert!(esw.host[1].send(frame).is_empty());
    }
    let other = pattern(69, 90);
    assert_eq!(esw.packet_out(0, &other), [other]);
    for frame in &frames[..POSTED] {
        assert_eq!(esw.packet_in(), Some((2, frame.clone())));
    }
    assert_eq!(esw.packet_in(), None, "the last waits");
    esw.ecpf.post(1);
    assert_eq!(
        esw.packet_in(),
        Some((2, frames[POSTED].clone())),
        "until a buffer comes"
    );
}

#[test]
fn a_host_link_reset_leaves_the_cpu_port() {
    let mut esw = Esw::new();
    esw.host[0].d.dev.rc().reset_link();
    let frame = pattern(50, 70);
    assert_eq!(esw.packet_out(0, &frame), std::slice::from_ref(&frame));
    esw.ecpf.arrive(&frame);
    assert_eq!(esw.packet_in(), Some((0, frame)));
}

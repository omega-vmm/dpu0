//! The eSwitch with no rules: each frame from a vport goes to the CPU port,
//! a packet-in tagged with its vport, and each packet-out goes out the
//! vport its tag names, each through the packet buffer and its
//! destination's queue.

mod common;

use common::{Esw, HOST_FNS, POSTED, VPORTS};
use dpu0::ecpf::regs::{VPORTS as VPORTS_REG, VPORTS_VPORTS_MASK};
use pci_host::pattern;

#[test]
fn the_eswitch_manager_has_a_queue_pair_and_a_controlq_and_counts_the_vports() {
    let mut esw = Esw::new();
    assert_eq!(esw.ecpf.d.vqs.len(), 3);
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

/// The frames each vport's queue and the CPU port's hold, as `dpu0_pkg`
/// has it.
const QDEPTH: usize = 8;

/// Lengths about the packet buffer's 64-byte beats.
const SIZES: [usize; 9] = [14, 60, 63, 64, 65, 127, 128, 129, 1514];

#[test]
fn frames_of_each_length_cross_the_eswitch() {
    let mut esw = Esw::new();
    for (i, len) in SIZES.into_iter().enumerate() {
        let frame = pattern(70 + i as u64, len);
        assert_eq!(
            esw.packet_out(0, &frame),
            std::slice::from_ref(&frame),
            "{len} bytes out"
        );
        assert!(esw.packet_out(2, &frame).is_empty());
        assert_eq!(
            esw.host[1].recv(),
            Some(frame.clone()),
            "{len} bytes to the host"
        );
        esw.host[1].post(1);
        assert!(esw.host[2].send(&frame).is_empty());
        assert_eq!(esw.packet_in(), Some((3, frame.clone())), "{len} bytes in");
        esw.ecpf.arrive(&frame);
        assert_eq!(
            esw.packet_in(),
            Some((0, frame)),
            "{len} bytes from the uplink"
        );
        esw.ecpf.post(2);
    }
}

#[test]
fn packet_ins_wait_in_their_queue_for_buffers() {
    let mut esw = Esw::new();
    let frames: Vec<_> = (0..POSTED as u64 + 3)
        .map(|i| pattern(80 + i, 90))
        .collect();
    for frame in &frames {
        assert!(esw.host[0].send(frame).is_empty());
    }
    for frame in &frames[..POSTED] {
        assert_eq!(esw.packet_in(), Some((1, frame.clone())));
    }
    assert_eq!(esw.packet_in(), None);
    esw.ecpf.post(3);
    for frame in &frames[POSTED..] {
        assert_eq!(esw.packet_in(), Some((1, frame.clone())), "after waiting");
    }
}

#[test]
fn a_full_queue_drops() {
    let mut esw = Esw::new();
    // The host function's buffers, the frame it holds, and its queue.
    let room = POSTED + 1 + QDEPTH;
    let frames: Vec<_> = (0..room as u64 + 2).map(|i| pattern(100 + i, 70)).collect();
    for frame in &frames {
        assert!(esw.packet_out(1, frame).is_empty());
    }
    esw.host[0].post(frames.len());
    for frame in &frames[..room] {
        assert_eq!(esw.host[0].recv().as_ref(), Some(frame));
    }
    assert_eq!(esw.host[0].recv(), None, "those past the queue dropped");
}

#[test]
fn a_frame_longer_than_a_slot_is_dropped() {
    let mut esw = Esw::new();
    esw.ecpf.arrive(&pattern(110, 2049));
    let frame = pattern(111, 100);
    esw.ecpf.arrive(&frame);
    assert_eq!(esw.packet_in(), Some((0, frame)), "the next goes on");
    assert_eq!(esw.packet_in(), None);
}

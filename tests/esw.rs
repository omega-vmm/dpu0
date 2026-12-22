//! The eSwitch with no rules: each frame from a vport goes to the CPU port,
//! a packet-in tagged with its vport, and each packet-out goes out the
//! vport its tag names, each through the packet buffer and its
//! destination's queue.

mod common;

use common::{Esw, HOST_FNS, POSTED, VPORTS, ecpf_driver, host_drivers};
use dpu0::Top;
use dpu0::ecpf::regs::{VPORTS as VPORTS_REG, VPORTS_VPORTS_MASK};
use ohm_test::rc::Port;
use pci_host::{BAR0, pattern};
use pcie_link::tlp::Request;
use virtio_host::driver::net::{HDR_LEN, Net, TXQ};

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

/// Longer than the packet buffer has slots: a reset that lost one a cycle
/// would lose them all.
const LONG_RESET: u64 = 100;

impl Esw {
    /// The host's link out of reset, and its drivers started again.
    fn start_host(&mut self) {
        let mut port = self.host[0].d.dev.function(0);
        port.rc().release_link();
        pci_host::enable_vfs(&mut port, HOST_FNS as u16 - 1);
        self.host = host_drivers(&port);
    }

    /// The DPU's link reset, and its driver started again.
    fn reset_ecpf(&mut self) {
        self.ecpf.d.dev.rc().reset_link();
        self.ecpf = ecpf_driver(self.ecpf.d.dev.function(0));
    }

    /// The packet buffer has slots for a full queue of each of two vports.
    fn assert_buffer_is_whole(&mut self, when: &str) {
        let frames: Vec<_> = (0..QDEPTH as u64).map(|i| pattern(200 + i, 70)).collect();
        let filler = pattern(199, 70);
        for vport in [2, 3] {
            // Its buffers and the frame it holds, then its queue.
            for frame in std::iter::repeat_n(&filler, POSTED + 1).chain(&frames) {
                self.packet_out(vport, frame);
            }
        }
        for f in [1, 2] {
            self.host[f].post(QDEPTH + 1);
            for frame in std::iter::repeat_n(&filler, POSTED + 1).chain(&frames) {
                assert_eq!(self.host[f].recv().as_ref(), Some(frame), "{when}");
            }
        }
    }
}

/// The notification of queue `q`, to put on the link with others.
fn doorbell(net: &mut Net<Port<Top>>, q: u16) -> Request {
    let at = BAR0 + net.d.notify_offset(q);
    let lane = at & 3;
    Request::mem_wr(
        net.d.dev.bar(at & !3),
        0x3 << lane,
        u32::from(q) << (8 * lane),
    )
}

/// Puts `frames` on `net`'s transmitq and its notification on the link, to
/// be sent in the cycles run next. Each has what goes ahead of it.
fn queue_frames(net: &mut Net<Port<Top>>, head: &[u8], frames: &[Vec<u8>]) {
    for frame in frames {
        let buf = net.d.data(&[&[0; HDR_LEN], head, &frame[..]].concat(), 0);
        net.d.add(TXQ, &[buf]);
    }
    let kick = doorbell(net, TXQ);
    net.d.dev.rc().queue(&kick);
}

#[test]
fn the_dpu_starts_while_the_host_is_in_reset() {
    let mut esw = Esw::new();
    esw.host[0].d.dev.rc().hold_link();
    {
        let mut rc = esw.ecpf.d.dev.rc();
        rc.reset_link();
        rc.run_for(LONG_RESET);
        assert!(!rc.busy(), "nothing to do until the host is up");
    }
    esw.reset_ecpf();
    for i in 0..40 {
        let frame = pattern(120 + i, 90);
        esw.ecpf.arrive(&frame);
        assert_eq!(esw.packet_in(), Some((0, frame)), "frame {i}");
        esw.ecpf.post(1);
    }
    esw.start_host();
    let frame = pattern(160, 90);
    assert!(esw.host[1].send(&frame).is_empty());
    assert_eq!(esw.packet_in(), Some((2, frame)));
    esw.assert_buffer_is_whole("once the host is up");
}

#[test]
fn a_host_reset_at_any_cycle_of_its_frames_loses_only_them() {
    let mut most = 0;
    for at in 0..260 {
        let mut esw = Esw::new();
        // The CPU port's buffers and the frame it holds, so that those after
        // wait in its queue.
        let first: Vec<_> = (0..=POSTED as u64).map(|i| pattern(i, 90)).collect();
        for frame in &first {
            esw.host[1].send(frame);
        }
        let cut: Vec<_> = (10..13).map(|i| pattern(i, 90)).collect();
        queue_frames(&mut esw.host[0], &[], &cut);
        let port = esw.host[0].d.dev.function(0);
        port.rc().run_for(at);
        port.rc().hold_link();
        port.rc().run_for(LONG_RESET);
        esw.start_host();
        let next: Vec<_> = (20..22).map(|i| pattern(i, 200)).collect();
        for frame in &next {
            esw.host[0].send(frame);
        }

        esw.ecpf.post(2 * QDEPTH);
        let got: Vec<_> = std::iter::from_fn(|| esw.packet_in()).collect();
        let (firsts, rest) = got.split_at(first.len());
        assert!(firsts.iter().map(|(_, f)| f).eq(&first), "reset at {at}");
        // Those of the frames cut off that were in, in order, then the next.
        let kept = rest.len() - next.len();
        assert!(at > 0 || kept == 0, "the first reset is before them");
        most = most.max(kept);
        let want: Vec<_> = cut[..kept].iter().chain(&next).collect();
        assert!(rest.iter().map(|(_, f)| f).eq(want), "reset at {at}");
        assert!(rest.iter().all(|&(vport, _)| vport == 1), "reset at {at}");
        esw.assert_buffer_is_whole(&format!("after a reset at {at}"));
    }
    assert_eq!(most, 3, "the last reset is after them");
}

#[test]
fn a_frame_the_dpus_reset_cuts_off_takes_no_other_functions() {
    let mut came = Vec::new();
    // Its 24 beats leave the eSwitch in a row.
    for at in (0..600).step_by(4) {
        let mut esw = Esw::new();
        let cut = pattern(1, 1514);
        queue_frames(&mut esw.ecpf, &[2, 0, 0, 0], std::slice::from_ref(&cut));
        esw.ecpf.d.dev.rc().run_for(at);
        esw.reset_ecpf();
        let got = esw.host[1].recv();
        came.push(got.is_some());
        assert!(got.is_none_or(|f| f == cut), "reset at {at}: whole or not");

        for (vport, seed) in [(3, 2), (2, 3)] {
            let frame = pattern(seed, 300);
            assert!(esw.packet_out(vport, &frame).is_empty());
            for f in 0..HOST_FNS {
                let want = (1 + f as u16 == vport).then(|| frame.clone());
                assert_eq!(esw.host[f].recv(), want, "function {f}, reset at {at}");
            }
        }
    }
    assert!(
        !came[0] && came[came.len() - 1],
        "resets before and after it"
    );
}

#[test]
fn a_functions_doorbells_hold_up_no_others_frames() {
    // Cycles a read of the host's memory takes, and those from a doorbell to
    // the next: each comes before the read for the one before it is done.
    const LATENCY: u64 = 100;
    const GAP: u64 = 20;
    const DOORBELLS: usize = 500;
    const FRAMES: usize = 8;

    for (busy, victim) in [(2, 0), (0, 2), (1, 2)] {
        let mut esw = Esw::new();
        let flood = doorbell(&mut esw.host[busy], TXQ);
        let frames: Vec<_> = (0..FRAMES as u64).map(|i| pattern(i, 60)).collect();
        esw.host[victim].d.dev.rc().set_latency(LATENCY);
        queue_frames(&mut esw.host[victim], &[], &frames);
        for _ in 0..DOORBELLS {
            let mut rc = esw.host[victim].d.dev.rc();
            rc.queue(&flood);
            rc.run_for(GAP);
        }
        let sent = esw.host[victim].d.drain(TXQ).len();
        assert_eq!(sent, FRAMES, "of {victim}'s, while {busy} notifies");
    }
}

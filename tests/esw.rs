//! The eSwitch with no rules: each frame from a vport goes to its
//! representor, the eSwitch manager's queue pair of the same number, and
//! each frame a representor sends goes out its vport.

use dpu0::Top;
use pci_host::{HOST, HOST_SIZE, pattern};
use pcie_sim::rc::Port;
use pcie_sim::testing::vfs;
use virtio_pci::driver::net::Net;

const HOST_FNS: usize = 3;
const VPORTS: u16 = 1 + HOST_FNS as u16;
const POSTED: usize = 4;

/// The host's functions, and the eSwitch manager, vport v's representor
/// its queue pair v; each queue pair started with `POSTED` receive buffers.
struct Esw {
    host: Vec<Net<Port<Top>>>,
    ecpf: Net<Port<Top>>,
}

impl Esw {
    fn new() -> Self {
        let [host, ecpf]: [Port<Top>; 2] = vfs().try_into().unwrap();
        // Each of the host's drivers has a share of its RAM.
        let host = (0..HOST_FNS)
            .map(|f| {
                let ram = HOST + f as u64 * HOST_SIZE / HOST_FNS as u64;
                let mut net = Net::new_in(host.function(f as u8), ram);
                net.post(POSTED);
                net
            })
            .collect();
        let mut ecpf = Net::new(ecpf);
        for v in 0..VPORTS {
            ecpf.post_on(v, POSTED);
        }
        Self { host, ecpf }
    }
}

#[test]
fn the_eswitch_manager_has_a_queue_pair_for_each_vport() {
    let esw = Esw::new();
    assert_eq!(esw.ecpf.d.vqs.len(), 2 * usize::from(VPORTS));
}

#[test]
fn a_host_function_sends_to_its_representor() {
    let mut esw = Esw::new();
    for f in 0..HOST_FNS {
        let frame = pattern(f as u64, 60 + f);
        assert!(esw.host[f].send(&frame).is_empty(), "not on the wire");
        let v = 1 + f as u16;
        assert_eq!(esw.ecpf.recv_on(v), Some(frame), "to vport {v}'s");
        for v in 0..VPORTS {
            assert_eq!(esw.ecpf.recv_on(v), None, "to representor {v} as well");
        }
    }
}

#[test]
fn a_representor_sends_out_its_vport() {
    let mut esw = Esw::new();
    let frame = pattern(10, 100);
    assert_eq!(
        esw.ecpf.send_on(0, &frame),
        std::slice::from_ref(&frame),
        "on the wire"
    );
    for f in 0..HOST_FNS {
        let frame = pattern(11 + f as u64, 64);
        let v = 1 + f as u16;
        assert!(esw.ecpf.send_on(v, &frame).is_empty(), "not on the wire");
        assert_eq!(esw.host[f].recv(), Some(frame), "to host function {f}");
    }
}

#[test]
fn the_uplink_sends_to_its_representor() {
    let mut esw = Esw::new();
    let frame = pattern(20, 1514);
    esw.ecpf.arrive(&frame);
    assert_eq!(esw.ecpf.recv_on(0), Some(frame));
    for (f, host) in esw.host.iter_mut().enumerate() {
        assert_eq!(host.recv(), None, "to host function {f}");
    }
}

#[test]
fn frames_from_the_host_and_the_uplink_both_reach_their_representors() {
    let mut esw = Esw::new();
    let (up, down) = (pattern(30, 200), pattern(31, 300));
    esw.ecpf.d.dev.rc().eth().push(up.clone());
    assert!(esw.host[0].send(&down).is_empty());
    assert_eq!(esw.ecpf.recv_on(0), Some(up));
    assert_eq!(esw.ecpf.recv_on(1), Some(down));
}

#[test]
fn a_frame_waiting_for_a_buffer_holds_up_no_other_function() {
    let mut esw = Esw::new();
    let frames: Vec<_> = (0..=POSTED as u64).map(|i| pattern(40 + i, 80)).collect();
    for frame in &frames {
        assert!(esw.ecpf.send_on(3, frame).is_empty());
    }
    let other = pattern(49, 90);
    assert!(esw.ecpf.send_on(1, &other).is_empty());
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
fn a_representor_without_buffers_holds_up_no_other() {
    let mut esw = Esw::new();
    let frames: Vec<_> = (0..=POSTED as u64).map(|i| pattern(60 + i, 80)).collect();
    for frame in &frames {
        assert!(esw.host[1].send(frame).is_empty());
    }
    let other = pattern(69, 90);
    esw.ecpf.arrive(&other);
    assert_eq!(esw.ecpf.recv_on(0), Some(other));
    for frame in &frames[..POSTED] {
        assert_eq!(esw.ecpf.recv_on(2).as_ref(), Some(frame));
    }
    assert_eq!(esw.ecpf.recv_on(2), None, "the last waits");
    esw.ecpf.post_on(2, 1);
    assert_eq!(
        esw.ecpf.recv_on(2).as_ref(),
        frames.last(),
        "until a buffer comes"
    );
}

#[test]
fn a_host_link_reset_leaves_the_representors() {
    let mut esw = Esw::new();
    esw.host[0].d.dev.rc().reset_link();
    let frame = pattern(50, 70);
    assert_eq!(esw.ecpf.send_on(0, &frame), std::slice::from_ref(&frame));
    esw.ecpf.arrive(&frame);
    assert_eq!(esw.ecpf.recv_on(0), Some(frame));
}

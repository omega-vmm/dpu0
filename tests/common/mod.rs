//! The eSwitch's vports and its CPU port as their drivers have them.

#![allow(dead_code, reason = "each test uses some of it")]

use ohm_test::rc::Port;
use ohm_test::vfs;
use ohm_test::wide::On;
use pci_testing::{BAR0, Function, HOST, HOST_SIZE};
use pcie_link::tlp::Request;
use std::collections::HashMap;
use virtio_testing::Driver;
use virtio_testing::driver::net::{GUEST_OFFLOADS, HDR_LEN, Net, TXQ};

/// The chip, on a host as wide as it is when a test says so.
type Top = On<dpu0::Top>;

pub(crate) const HOST_FNS: usize = 3;
pub(crate) const VPORTS: u16 = 1 + HOST_FNS as u16;
pub(crate) const POSTED: usize = 4;
/// The frames each vport's queue and the CPU port's hold.
pub(crate) const QDEPTH: usize = dpu0::params::QDEPTH as usize;
/// The CPU port's tag ahead of each frame.
const TAG_LEN: usize = 4;

/// The host's functions, and the eSwitch manager, whose queue pair is the
/// CPU port; each started with `POSTED` receive buffers.
pub(crate) struct Esw {
    pub(crate) host: Vec<Net<Port<Top>>>,
    pub(crate) ecpf: Net<Port<Top>>,
}

/// The driver of each of the host's functions, on `host`'s link, with a
/// share of its RAM.
pub(crate) fn host_drivers(host: &Port<Top>) -> Vec<Net<Port<Top>>> {
    // All before any starts, as each new one clears rings at the RAM's start.
    let drivers: Vec<_> = (0..HOST_FNS)
        .map(|f| Driver::new(host.function(f as u8)))
        .collect();
    let start = |(f, mut d): (usize, Driver<_>)| {
        let share = HOST + f as u64 * HOST_SIZE / HOST_FNS as u64;
        let used = d.alloc(0, 1);
        d.alloc(share.saturating_sub(used), 1);
        for q in 0..d.vqs.len() {
            d.vqs[q] = d.ring(d.vqs[q].size);
        }
        let offered = d.device_features();
        d.start(offered & !GUEST_OFFLOADS);
        let rx = HashMap::new();
        let mut net = Net { d, rx };
        net.post(POSTED);
        net
    };
    drivers.into_iter().enumerate().map(start).collect()
}

pub(crate) fn ecpf_driver(ecpf: Port<Top>) -> Net<Port<Top>> {
    let mut net = Net::new(ecpf);
    net.post(POSTED);
    net
}

impl Esw {
    pub(crate) fn new() -> Self {
        let [host, ecpf]: [Port<Top>; 2] = vfs().try_into().unwrap();
        Self {
            host: host_drivers(&host),
            ecpf: ecpf_driver(ecpf),
        }
    }

    /// The eSwitch manager's register at `at`.
    pub(crate) fn reg(&mut self, at: u64) -> u32 {
        self.ecpf.d.dev.mem_read(BAR0 + at, 0xf)
    }

    /// The next packet-in: the vport it came in on, and its frame.
    pub(crate) fn packet_in(&mut self) -> Option<(u16, Vec<u8>)> {
        let mut frame = self.ecpf.recv()?;
        let tag: Vec<u8> = frame.drain(..TAG_LEN).collect();
        assert_eq!(tag[2..], [0, 0], "the tag past its vport");
        Some((u16::from_le_bytes([tag[0], tag[1]]), frame))
    }

    /// The frames on the wire once `frame` is sent out of `vport`.
    pub(crate) fn packet_out(&mut self, vport: u16, frame: &[u8]) -> Vec<Vec<u8>> {
        let [lo, hi] = vport.to_le_bytes();
        self.ecpf.send(&[&[lo, hi, 0, 0][..], frame].concat())
    }

    /// The host's link out of reset, and its drivers started again.
    pub(crate) fn start_host(&mut self) {
        let mut port = self.host[0].d.dev.function(0);
        port.rc().release_link();
        pci_testing::enable_vfs(&mut port, HOST_FNS as u16 - 1);
        self.host = host_drivers(&port);
    }

    /// The DPU's link reset, and its driver started again.
    pub(crate) fn reset_ecpf(&mut self) {
        self.ecpf.d.dev.rc().reset_link();
        self.ecpf = ecpf_driver(self.ecpf.d.dev.function(0));
    }
}

/// The notification of queue `q`, to put on the link with others.
pub(crate) fn doorbell(net: &mut Net<Port<Top>>, q: u16) -> Request {
    let at = BAR0 + net.d.notify_offset(q);
    let lane = at & 3;
    Request::mem_wr(
        net.d.dev.bar(at & !3),
        0x3 << lane,
        u32::from(q) << (8 * lane),
    )
}

/// Puts `frames` on `net`'s transmitq, each with what goes ahead of it.
pub(crate) fn add_frames(net: &mut Net<Port<Top>>, head: &[u8], frames: &[Vec<u8>]) {
    for frame in frames {
        let buf = net.d.data(&[&[0; HDR_LEN], head, &frame[..]].concat(), 0);
        net.d.add(TXQ, &[buf]);
    }
}

/// Puts `frames` on `net`'s transmitq and its notification on the link, to
/// be sent in the cycles run next. Each has what goes ahead of it.
pub(crate) fn queue_frames(net: &mut Net<Port<Top>>, head: &[u8], frames: &[Vec<u8>]) {
    add_frames(net, head, frames);
    let kick = doorbell(net, TXQ);
    net.d.dev.rc().queue(&kick);
}

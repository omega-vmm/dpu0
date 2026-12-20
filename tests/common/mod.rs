//! The eSwitch's vports and its CPU port as their drivers have them.

use dpu0::Top;
use pci_host::{BAR0, Function, HOST, HOST_SIZE};
use pcie_sim::rc::Port;
use pcie_sim::testing::vfs;
use virtio_host::driver::net::Net;

pub(crate) const HOST_FNS: usize = 3;
pub(crate) const VPORTS: u16 = 1 + HOST_FNS as u16;
pub(crate) const POSTED: usize = 4;
/// The CPU port's tag ahead of each frame, as `dpu0_esw` has it.
const TAG_LEN: usize = 4;

/// The host's functions, and the eSwitch manager, whose queue pair is the
/// CPU port; each started with `POSTED` receive buffers.
pub(crate) struct Esw {
    pub(crate) host: Vec<Net<Port<Top>>>,
    pub(crate) ecpf: Net<Port<Top>>,
}

impl Esw {
    pub(crate) fn new() -> Self {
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
        ecpf.post(POSTED);
        Self { host, ecpf }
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
}

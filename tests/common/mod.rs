//! The eSwitch's vports as their drivers have them.

use dpu0::Top;
use pci_host::{HOST, HOST_SIZE};
use pcie_sim::rc::Port;
use pcie_sim::testing::vfs;
use virtio_pci::driver::net::Net;

pub(crate) const HOST_FNS: usize = 3;
pub(crate) const VPORTS: u16 = 1 + HOST_FNS as u16;
pub(crate) const POSTED: usize = 4;

/// The host's functions, and the eSwitch manager, vport v's representor
/// its queue pair v; each queue pair started with `POSTED` receive buffers.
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
        for v in 0..VPORTS {
            ecpf.post_on(v, POSTED);
        }
        Self { host, ecpf }
    }
}

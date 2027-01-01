//! The host's functions, a PF and its VFs, as their driver has them.

use dpu0::Top;
use dpu0::params::QSIZE;
use ohm_test::rc::Port;
use ohm_test::vfs;
use pci_testing::Wire;
use virtio_bindings::virtio_config::VIRTIO_F_SR_IOV;
use virtio_bindings::virtio_ids::VIRTIO_ID_NET;
use virtio_testing::Virtio;
use virtio_testing::driver::net::TXQ;
use virtio_testing::suite::net::{self, FEATURES};

/// The host's function `f`.
fn function(f: u8) -> Port<Top> {
    vfs::<Top>().swap_remove(0).function(f)
}

const fn virtio(new: fn() -> Port<Top>, features: u64) -> Virtio<Port<Top>> {
    Virtio {
        new,
        id: VIRTIO_ID_NET as u16,
        features,
        sizes: &[QSIZE as u16; 2],
        nop_queue: TXQ,
        nop: net::nop,
        drain: |p| drop(p.sent()),
    }
}

/// A PF with VFs offers `VIRTIO_F_SR_IOV`.
const PF_FEATURES: u64 = FEATURES | 1 << VIRTIO_F_SR_IOV;

mod host_pf {
    use super::*;

    const VIRTIO: Virtio<Port<Top>> = virtio(|| function(0), PF_FEATURES);
    virtio_testing::virtio_conformance!(VIRTIO);
}

mod host_vf {
    use super::*;

    const VIRTIO: Virtio<Port<Top>> = virtio(|| function(2), FEATURES);
    virtio_testing::virtio_conformance!(VIRTIO);
}

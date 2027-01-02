//! A function's registers on the virtio PCI transport (virtio 1.4, 4.1):
//! the common configuration, its notifications and ISR status, and its
//! `virtio_pci_cfg_cap`, as ohm's `virtio_pci` has them.
//!
//! `FEATURES_OK` sticks only if the driver took nothing not offered, and took
//! `REQUIRED`. A vector the function does not have reads back as `NO_VECTOR`.
//! A bit of `device_status` stays set, and the driver's features stay as they
//! are from `FEATURES_OK` on, until a reset. Writing 0 to `device_status`
//! resets the function once nothing it has under way is left; until then the
//! status reads as before.

use super::queue;
use crate::params;
use crate::regs::{self, ISR, NOTIFY};
use ohm_sim::Identity;
use ohm_sim::axi::Op;
use ohm_sim::bridge::ConfigAccess;
use ohm_sim::config::CAPS;

const F_VERSION_1: u64 = 1 << 32;
const F_ACCESS_PLATFORM: u64 = 1 << 33;
const F_ORDER_PLATFORM: u64 = 1 << 36;
pub const F_SR_IOV: u64 = 1 << 37;
pub const FEATURES: u64 = F_VERSION_1 | F_ACCESS_PLATFORM | F_ORDER_PLATFORM;
const REQUIRED: u64 = F_VERSION_1 | F_ACCESS_PLATFORM;

const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
const NEEDS_RESET: u8 = 0x40;
pub const NO_VECTOR: u16 = 0xffff;

/// The ID of a vendor-specific capability, and virtio's `cfg_type` of the
/// window.
const CAP_VENDOR: u32 = 0x09;
const PCI_CFG: u32 = 5;

#[derive(Debug)]
pub struct Registers {
    identity: &'static Identity,
    features: u64,
    device_select: u32,
    driver_select: u32,
    driver_features: u64,
    status: u8,
    config_vector: u16,
    queue_select: u16,
    pub queues: Vec<queue::Regs>,
    pub isr: u32,
    pub resetting: bool,
    window: Window,
}

/// `virtio_pci_cfg_cap`'s registers.
#[derive(Debug, Default)]
struct Window {
    bar: u32,
    offset: u32,
    length: u32,
    data: u32,
}

/// What of `value` its 32-bit half `select` is.
const fn half(value: u64, select: u32) -> u32 {
    match select {
        0 => value as u32,
        1 => (value >> 32) as u32,
        _ => 0,
    }
}

fn set_half(value: &mut u64, high: bool, op: &Op) {
    let new = u64::from(op.on(half(*value, high.into())));
    *value = if high {
        *value & 0xffff_ffff | new << 32
    } else {
        *value >> 32 << 32 | new
    };
}

const fn join(high: u16, low: u16) -> u32 {
    (high as u32) << 16 | low as u32
}

impl Registers {
    pub fn new(identity: &'static Identity, features: u64, queues: usize) -> Self {
        let queue = queue::Regs {
            size: params::QSIZE as u16,
            vector: NO_VECTOR,
            enable: false,
            desc: 0,
            driver: 0,
            device: 0,
        };
        Self {
            identity,
            features,
            device_select: 0,
            driver_select: 0,
            driver_features: 0,
            status: 0,
            config_vector: NO_VECTOR,
            queue_select: 0,
            queues: vec![queue; queues],
            isr: 0,
            resetting: false,
            window: Window::default(),
        }
    }

    /// As its driver's reset leaves it, which is not its configuration space's.
    pub fn reset(&mut self) {
        let window = std::mem::take(&mut self.window);
        *self = Self {
            window,
            ..Self::new(self.identity, self.features, self.queues.len())
        };
    }

    /// Whether its queues may run.
    pub const fn live(&self) -> bool {
        self.status & (DRIVER_OK | NEEDS_RESET) == DRIVER_OK && !self.resetting
    }

    /// It is broken until its next reset. The vector to say so by, if any.
    pub fn needs_reset(&mut self) -> Option<u16> {
        self.status |= NEEDS_RESET;
        self.isr |= regs::ISR_CONFIG_MASK;
        (self.config_vector != NO_VECTOR).then_some(self.config_vector)
    }

    /// Makes the access `op` at `offset` of BAR0. A notification is the queue
    /// returned. `more` has the registers past the transport's.
    pub fn access(
        &mut self,
        offset: u64,
        op: &Op,
        more: &dyn Fn(u64) -> u32,
    ) -> (u32, Option<u16>) {
        let read = self.read(offset, more);
        if !op.is_write() {
            if offset == ISR {
                self.isr = 0;
            }
            return (read, None);
        }
        if offset == NOTIFY {
            return (read, Some(op.on(0) as u16));
        }
        self.write(offset, op, read);
        (read, None)
    }

    fn read(&self, offset: u64, more: &dyn Fn(u64) -> u32) -> u32 {
        let queue = self.queues.get(usize::from(self.queue_select));
        let of = |field: fn(&queue::Regs) -> u32| queue.map_or(0, field);
        match offset {
            regs::COMMON_DEVICE_FEATURE_SELECT => self.device_select,
            regs::COMMON_DEVICE_FEATURE => half(self.features, self.device_select),
            regs::COMMON_DRIVER_FEATURE_SELECT => self.driver_select,
            regs::COMMON_DRIVER_FEATURE => half(self.driver_features, self.driver_select),
            regs::COMMON_CONFIG_MSIX_VECTOR => join(self.queues.len() as u16, self.config_vector),
            regs::COMMON_DEVICE_STATUS => join(self.queue_select, self.status.into()),
            regs::COMMON_QUEUE_SIZE => of(|q| join(q.vector, q.size)),
            regs::COMMON_QUEUE_ENABLE => of(|q| q.enable.into()),
            regs::COMMON_QUEUE_DESC_LO => of(|q| half(q.desc, 0)),
            regs::COMMON_QUEUE_DESC_HI => of(|q| half(q.desc, 1)),
            regs::COMMON_QUEUE_DRIVER_LO => of(|q| half(q.driver, 0)),
            regs::COMMON_QUEUE_DRIVER_HI => of(|q| half(q.driver, 1)),
            regs::COMMON_QUEUE_DEVICE_LO => of(|q| half(q.device, 0)),
            regs::COMMON_QUEUE_DEVICE_HI => of(|q| half(q.device, 1)),
            ISR => self.isr,
            _ => more(offset),
        }
    }

    /// Writes `op` to a register of the common configuration, which reads `old`.
    fn write(&mut self, offset: u64, op: &Op, old: u32) {
        let new = op.on(old);
        let vectors = self.identity.msix_vectors;
        let vector = |v: u32| {
            if v < vectors { v as u16 } else { NO_VECTOR }
        };
        match offset {
            regs::COMMON_DEVICE_FEATURE_SELECT => self.device_select = new,
            regs::COMMON_DRIVER_FEATURE_SELECT => self.driver_select = new,
            regs::COMMON_DRIVER_FEATURE
                if self.driver_select < 2 && self.status & FEATURES_OK == 0 =>
            {
                set_half(&mut self.driver_features, self.driver_select == 1, op);
            }
            regs::COMMON_CONFIG_MSIX_VECTOR => self.config_vector = vector(new & 0xffff),
            regs::COMMON_DEVICE_STATUS => {
                self.queue_select = (new >> 16) as u16;
                if matches!(op, Op::Write { strb, .. } if strb[0] & 1 != 0) {
                    self.set_status(new as u8);
                }
            }
            _ => {}
        }
        let Some(q) = self.queues.get_mut(usize::from(self.queue_select)) else {
            return;
        };
        match offset {
            regs::COMMON_QUEUE_SIZE => (q.size, q.vector) = (new as u16, vector(new >> 16)),
            regs::COMMON_QUEUE_ENABLE => q.enable = new & 1 != 0,
            regs::COMMON_QUEUE_DESC_LO => set_half(&mut q.desc, false, op),
            regs::COMMON_QUEUE_DESC_HI => set_half(&mut q.desc, true, op),
            regs::COMMON_QUEUE_DRIVER_LO => set_half(&mut q.driver, false, op),
            regs::COMMON_QUEUE_DRIVER_HI => set_half(&mut q.driver, true, op),
            regs::COMMON_QUEUE_DEVICE_LO => set_half(&mut q.device, false, op),
            regs::COMMON_QUEUE_DEVICE_HI => set_half(&mut q.device, true, op),
            _ => {}
        }
    }

    fn set_status(&mut self, status: u8) {
        if status == 0 {
            self.resetting = true;
            return;
        }
        let took = self.driver_features;
        let agreed = took & !self.features == 0 && took & REQUIRED == REQUIRED;
        let refused = if agreed { 0 } else { FEATURES_OK };
        self.status |= status & !NEEDS_RESET & !refused;
    }

    /// Makes `access` to the capabilities, and returns what it reads. An
    /// access to the window's data is one of BAR0 by `bar0`, memory enabled
    /// or not.
    pub fn config(
        &mut self,
        access: &ConfigAccess,
        bar0: &mut dyn FnMut(&mut Self, u64, &Op) -> u32,
    ) -> u32 {
        let window = window_of(self.identity);
        let Some((data, be)) = access.write else {
            if access.reg == window + 4
                && let Some((offset, strb)) = self.through()
            {
                let lane = 8 * (self.window.offset % 4);
                let read = bar0(self, offset, &Op::Read(1)) >> lane;
                let op = Op::Write {
                    data: vec![read],
                    strb: vec![strb >> (lane / 8)],
                };
                self.window.data = op.on(self.window.data);
            }
            let w = &self.window;
            let caps = self.identity.caps;
            let at = access.reg.checked_sub(CAPS / 4).map(usize::from);
            return match access.reg.wrapping_sub(window) {
                1 => w.bar | caps[at.unwrap()],
                2 => w.offset,
                3 => w.length,
                4 => w.data,
                _ => at.and_then(|at| caps.get(at)).copied().unwrap_or(0),
            };
        };
        let op = Op::Write {
            data: vec![data],
            strb: vec![be],
        };
        match access.reg.wrapping_sub(window) {
            1 => self.window.bar = op.on(self.window.bar) & 0xff,
            2 => self.window.offset = op.on(self.window.offset),
            3 => self.window.length = op.on(self.window.length),
            4 => {
                self.window.data = op.on(self.window.data);
                if let Some((offset, strb)) = self.through() {
                    let write = Op::Write {
                        data: vec![self.window.data << (8 * (self.window.offset % 4))],
                        strb: vec![strb],
                    };
                    bar0(self, offset, &write);
                }
            }
            _ => {}
        }
        0
    }

    /// The DW of BAR0 the window is on and the bytes of it, if it is on any.
    fn through(&self) -> Option<(u64, u8)> {
        let w = &self.window;
        let lane = w.offset % 4;
        let strb = match w.length {
            1 => 0x1 << lane,
            2 if lane.is_multiple_of(2) => 0x3 << lane,
            4 if lane == 0 => 0xf,
            _ => return None,
        };
        let offset = u64::from(w.offset - lane);
        (w.bar == 0 && offset < self.identity.bar0_size).then_some((offset, strb))
    }
}

/// The configuration DW at which the window's capability is.
fn window_of(identity: &Identity) -> u16 {
    let first = |&(_, &dw): &(usize, &u32)| dw & 0xff == CAP_VENDOR && dw >> 24 == PCI_CFG;
    let at = identity.caps.iter().enumerate().find(first);
    CAPS / 4 + at.expect("a virtio_pci_cfg_cap").0 as u16
}

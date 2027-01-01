//! A stand-in for the switch's core, with no tables: each frame from a vport
//! goes to the CPU port, and each from there to the vport that its tag names,
//! or nowhere if there is none. Every command is refused.
//!
//! The boundary is the core's own. It has no clock and does no I/O: whole
//! frames and commands go in, and what is to be done of them comes out, in
//! order.

use super::VPORTS;

const VIRTIO_NET_ERR: u8 = 1;

/// Names a read of the DPU OS's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadId(u64);

/// What is to be done, in the order given.
#[derive(Debug)]
#[expect(dead_code, reason = "the stand-in reads and writes no memory")]
pub enum Output {
    /// Send the frame out of each vport v of bit v in `vports`.
    Forward { vports: u8, frame: Vec<u8> },
    /// Send the frame, which came in on `vport`, to the CPU port.
    PacketIn { vport: u8, frame: Vec<u8> },
    /// The command is done: the bytes to write for it.
    Reply(Vec<u8>),
    /// Read memory, and give what is there to `Switch::memory_read`.
    Read {
        id: ReadId,
        address: u64,
        bytes: usize,
    },
    /// Write memory. There is nothing to answer.
    Write { address: u64, data: Vec<u8> },
}

#[derive(Debug)]
pub struct Switch;

impl Switch {
    pub const fn uses_memory(&self) -> bool {
        false
    }

    pub fn frame(&mut self, vport: u8, frame: Vec<u8>) -> Vec<Output> {
        vec![Output::PacketIn { vport, frame }]
    }

    pub fn packet_out(&mut self, vport: u32, frame: Vec<u8>) -> Vec<Output> {
        if vport >= VPORTS.into() {
            return Vec::new();
        }
        let vports = 1 << vport;
        vec![Output::Forward { vports, frame }]
    }

    pub fn command(&mut self, _command: Vec<u8>, room: usize) -> Vec<Output> {
        vec![Output::Reply(vec![VIRTIO_NET_ERR; room.min(1)])]
    }

    pub fn memory_read(&mut self, _id: ReadId, _data: Option<&[u8]>) -> Vec<Output> {
        Vec::new()
    }

    /// The eSwitch manager's function is reset.
    pub fn reset_tables(&mut self) -> Vec<Output> {
        Vec::new()
    }

    /// The DPU's link is.
    pub fn reset(&mut self) {}
}

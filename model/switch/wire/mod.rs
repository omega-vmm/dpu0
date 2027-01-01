//! Every byte layout that software shares with the switch, each defined once:
//! a frame's key, the controlq's commands and replies, the exact table in
//! memory, and compiled P4 programs. Numbers are little-endian, but for those
//! in a key, which are in the frame's own byte order.

#![allow(
    dead_code,
    unused_imports,
    reason = "a format is whole here, though the switch itself may only read or write it"
)]

mod action;
mod command;
mod edit;
pub mod key;
mod memory;
mod parser;
mod program;

pub use action::{Action, EntryAction, Forward, Match};
pub use command::{Command, Reply, Rule};
pub use edit::{EDIT_BYTES, EDIT_DATA, Edit, Source, WRITES, Write};
pub use memory::{COUNTS_AT, ENTRY_BYTES, MAX_SETS_LOG2, MemoryEntry, SET_BYTES, WAYS};
pub use parser::{FIELDS, Field, KEYSETS, Keyset, LAYERS, Pick, ROW_BYTES, Row, Select, WINDOW};
pub use program::{Program, ProgramRule};

/// The bytes of a frame that the parser and the edits reach.
pub const HEAD: usize = 64;

/// Frames, and their bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub packets: u64,
    pub bytes: u64,
}

impl Counts {
    pub const BYTES: usize = 16;
    /// What READ has for a match whose counts are in memory.
    pub const IN_MEMORY: Self = Self {
        packets: u64::MAX,
        bytes: u64::MAX,
    };

    pub(super) const fn add(&mut self, frame_bytes: usize) {
        self.packets = self.packets.wrapping_add(1);
        self.bytes = self.bytes.wrapping_add(frame_bytes as u64);
    }

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        out[..8].copy_from_slice(&self.packets.to_le_bytes());
        out[8..].copy_from_slice(&self.bytes.to_le_bytes());
        out
    }

    pub fn decode(from: &[u8; Self::BYTES]) -> Self {
        Self {
            packets: u64_at(from, 0),
            bytes: u64_at(from, 8),
        }
    }
}

fn u16_at(from: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([from[at], from[at + 1]])
}

fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(from[at..at + 8].try_into().expect("8 bytes"))
}

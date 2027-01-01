//! The exact table in the DPU OS's memory: sets of [`WAYS`] entries, 64 bytes
//! each, a match's set being the low bits of [`Match::hash`].

use super::{Counts, EntryAction, Match, u16_at};

pub const WAYS: usize = 4;
pub const ENTRY_BYTES: usize = 64;
pub const SET_BYTES: usize = WAYS * ENTRY_BYTES;
/// Where an entry has its counts, the only part of it that the switch writes.
pub const COUNTS_AT: usize = 48;
/// The most sets there may be, as a power of two.
pub const MAX_SETS_LOG2: u16 = 22;

/// An entry:
///
/// | bytes | |
/// |-------|------------------------------------|
/// | 0     | bit 0: that there is one           |
/// | 2-3   | its edit                           |
/// | 4-5   | its action, and its vports or state|
/// | 6-7   | its table                          |
/// | 8-47  | its value, then zeros              |
/// | 48-55 | the frames that took it            |
/// | 56-63 | and their bytes                    |
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryEntry {
    pub matches: Match,
    pub action: EntryAction,
    pub counts: Counts,
}

impl MemoryEntry {
    /// The entry of `exact_bytes` of value there, if there is one, and its action
    /// is one that an entry can have. Nothing has checked what software wrote:
    /// it may be to no vport or edit there is.
    pub fn decode(b: &[u8; ENTRY_BYTES], exact_bytes: usize) -> Option<Self> {
        if b[0] & 1 == 0 {
            return None;
        }
        Some(Self {
            matches: Match {
                table: u16_at(b, 6),
                value: b[8..8 + exact_bytes].to_vec(),
            },
            action: EntryAction::decode(b[4], b[5], u16_at(b, 2))?,
            counts: Counts::decode(b[COUNTS_AT..].try_into().expect("the counts' length")),
        })
    }

    pub fn encode(&self) -> [u8; ENTRY_BYTES] {
        let (action, edit) = self.action.encode();
        let mut out = [0; ENTRY_BYTES];
        out[0] = 1;
        out[2..4].copy_from_slice(&edit.to_le_bytes());
        out[4..6].copy_from_slice(&action);
        out[6..8].copy_from_slice(&self.matches.table.to_le_bytes());
        out[8..8 + self.matches.value.len()].copy_from_slice(&self.matches.value);
        out[COUNTS_AT..].copy_from_slice(&self.counts.encode());
        out
    }
}

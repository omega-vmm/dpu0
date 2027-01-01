//! The exact table in the DPU OS's memory.
//!
//! The switch caches none of it. Frames that wait for one set share a read of
//! it, and their counts are written back as they go on, so what is in memory
//! is always whole. The chip's own table would only save reads, which is a
//! matter of time; as a cache it would need entries filled, evicted, and read
//! again when they change. Software cannot tell the difference but by
//! `ReadMatch`, which always has [`Counts::IN_MEMORY`], an answer that the
//! driver must take from any chip, and then reads memory itself.

use super::wire::{
    COUNTS_AT, Counts, ENTRY_BYTES, EntryAction, Match, MemoryEntry, SET_BYTES, WAYS,
};

/// Where the table is.
#[derive(Clone, Copy, Debug)]
pub(super) struct Memory {
    base: u64,
    sets: u32,
}

impl Memory {
    pub(super) const fn new(base: u64, sets_log2: u16) -> Self {
        Self {
            base,
            sets: 1 << sets_log2,
        }
    }

    /// The address of the set that a match is in.
    pub(super) fn set_of(self, matches: &Match) -> u64 {
        let set = matches.hash() % self.sets;
        self.base.wrapping_add(u64::from(set) * SET_BYTES as u64)
    }
}

/// A set as it was read.
#[derive(Debug)]
pub(super) struct Set {
    address: u64,
    entries: [Option<MemoryEntry>; WAYS],
    counted: [bool; WAYS],
}

impl Set {
    /// None if `data` is not a whole set.
    pub(super) fn decode(address: u64, data: &[u8], exact_bytes: usize) -> Option<Self> {
        let data: &[u8; SET_BYTES] = data.try_into().ok()?;
        let entry =
            |way: usize| MemoryEntry::decode(data[way * ENTRY_BYTES..].first_chunk()?, exact_bytes);
        Some(Self {
            address,
            entries: std::array::from_fn(entry),
            counted: [false; WAYS],
        })
    }

    /// The action for a frame of this match, which its entry counts.
    pub(super) fn take(&mut self, matches: &Match, frame_bytes: usize) -> Option<EntryAction> {
        let ways = self.entries.iter_mut().zip(&mut self.counted);
        let (entry, counted) = ways
            .filter_map(|(e, counted)| Some((e.as_mut()?, counted)))
            .find(|(e, _)| e.matches == *matches)?;
        entry.counts.add(frame_bytes);
        *counted = true;
        Some(entry.action)
    }

    /// What is to be written: the counts of each entry that a frame took, and
    /// where.
    pub(super) fn writes(&self) -> impl Iterator<Item = (u64, [u8; Counts::BYTES])> {
        let ways = self.entries.iter().zip(self.counted).enumerate();
        ways.filter(|(_, (_, counted))| *counted)
            .filter_map(|(way, (entry, _))| {
                let at = self
                    .address
                    .wrapping_add((way * ENTRY_BYTES + COUNTS_AT) as u64);
                Some((at, entry.as_ref()?.counts.encode()))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_counts_of_entries_taken_are_written() {
        let of = |i: u8| Match {
            table: 9,
            value: vec![i; 16],
        };
        let mut data = [0; SET_BYTES];
        for way in [1, 3] {
            let counts = Counts {
                packets: 5,
                bytes: 500,
            };
            let entry = MemoryEntry {
                matches: of(way),
                action: EntryAction::Drop,
                counts,
            };
            let at = usize::from(way) * ENTRY_BYTES;
            data[at..at + ENTRY_BYTES].copy_from_slice(&entry.encode());
        }
        let mut set = Set::decode(0x1_0000, &data, 16).unwrap();
        assert_eq!(set.take(&of(0), 60), None);
        assert_eq!(set.take(&of(3), 60), Some(EntryAction::Drop));
        assert_eq!(set.take(&of(3), 70), Some(EntryAction::Drop));
        let counts = Counts {
            packets: 7,
            bytes: 630,
        }
        .encode();
        assert_eq!(
            set.writes().collect::<Vec<_>>(),
            [(0x1_0000 + 3 * 64 + 48, counts)]
        );
        assert!(Set::decode(0, &data[1..], 16).is_none(), "a set cut short");
    }
}

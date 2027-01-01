//! The chip's own exact table, for a driver that gives it no memory: sets of
//! [`WAYS`] entries, so that a match has a place only while its set has one.

use super::wire::{Counts, EntryAction, Match, WAYS};

#[derive(Debug)]
pub(super) struct Exact {
    /// Set after set.
    entries: Vec<Option<(Match, EntryAction)>>,
    /// Kept when an entry is deleted, and cleared when one is set.
    counts: Vec<Counts>,
    /// An entry has been set.
    used: bool,
}

impl Exact {
    pub(super) fn new(entries: u16) -> Self {
        let entries = usize::from(entries);
        Self {
            entries: vec![None; entries],
            counts: vec![Counts::default(); entries],
            used: false,
        }
    }

    /// Where a match is, or else the first free place of its set.
    pub(super) fn set(&mut self, matches: Match, action: EntryAction) -> Option<u16> {
        self.used = true;
        let first = self.first(&matches);
        let free = || (first..first + WAYS).find(|&i| self.entries[i].is_none());
        let index = self.find(&matches).or_else(free)?;
        self.entries[index] = Some((matches, action));
        self.counts[index] = Counts::default();
        Some(index as u16)
    }

    pub(super) fn delete(&mut self, index: u16) {
        self.entries[usize::from(index)] = None;
    }

    pub(super) fn counts(&self, index: u16) -> Counts {
        self.counts[usize::from(index)]
    }

    /// Whether an entry was ever set, even if none is there now.
    pub(super) const fn was_used(&self) -> bool {
        self.used
    }

    /// The action for a frame of this match, which its entry counts.
    pub(super) fn take(&mut self, matches: &Match, frame_bytes: usize) -> Option<EntryAction> {
        let index = self.find(matches)?;
        self.counts[index].add(frame_bytes);
        self.entries[index].as_ref().map(|(_, action)| *action)
    }

    fn first(&self, matches: &Match) -> usize {
        set_of(matches, self.entries.len() / WAYS) * WAYS
    }

    fn find(&self, matches: &Match) -> Option<usize> {
        let first = self.first(matches);
        (first..first + WAYS).find(|&i| self.entries[i].as_ref().is_some_and(|(m, _)| m == matches))
    }
}

/// The set that a match is in, of `sets`, a power of two: the remainder of the
/// match, as a polynomial whose highest bits are its number's, by a primitive
/// one. So matches that differ in a few bits in a row are in sets of their
/// own. It is not the hash of the table in memory, `Match::hash`.
pub(super) fn set_of(matches: &Match, sets: usize) -> usize {
    let low_terms = match sets.ilog2() {
        8 => 0x1d,
        9 => 0x11,
        10 => 0x09,
        11 => 0x05,
        12 => 0x53,
        13 => 0x1b,
        // Of no chip, but for tests.
        _ => 1,
    };
    let [low, high] = matches.table.to_le_bytes();
    let bytes = [high, low].into_iter();
    bytes
        .chain(matches.value.iter().rev().copied())
        .flat_map(|byte| (0..8).rev().map(move |bit| usize::from(byte >> bit & 1)))
        .fold(0, |rest, bit| {
            let next = rest << 1 | bit;
            if next < sets {
                next
            } else {
                // Takes off the polynomial's highest term with the rest of it.
                (next ^ low_terms) & (sets - 1)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(i: u8) -> Match {
        Match {
            table: 1,
            value: vec![i; 16],
        }
    }

    #[test]
    fn a_full_set_refuses_a_match_until_one_goes() {
        // One set, which every match is in.
        let mut t = Exact::new(4);
        assert!(!t.was_used());
        assert_eq!(
            [0, 1, 2, 3].map(|i| t.set(of(i), EntryAction::Drop)),
            [0, 1, 2, 3].map(Some)
        );
        assert_eq!(t.set(of(4), EntryAction::Drop), None);
        t.delete(2);
        assert_eq!(t.take(&of(2), 64), None);
        assert_eq!(t.set(of(4), EntryAction::Drop), Some(2));
    }

    #[test]
    fn a_match_set_again_keeps_its_place_and_not_its_counts() {
        let mut t = Exact::new(1024);
        let at = t.set(of(1), EntryAction::Drop).unwrap();
        assert_eq!(t.take(&of(1), 99), Some(EntryAction::Drop));
        assert_eq!(
            t.take(&Match { table: 2, ..of(1) }, 99),
            None,
            "another table's"
        );
        assert_eq!(
            t.counts(at),
            Counts {
                packets: 1,
                bytes: 99
            }
        );
        let next = EntryAction::Next { state: 3 };
        assert_eq!(t.set(of(1), next), Some(at));
        assert_eq!(t.counts(at), Counts::default());
        assert_eq!(t.take(&of(1), 99), Some(next));
    }

    #[test]
    fn a_match_is_in_the_set_that_the_chip_has_it_in() {
        let of = Match {
            table: 9,
            value: (1..=16).collect(),
        };
        // By the masks of rtl/dpu0_exact.sv.
        assert_eq!(set_of(&of, 1 << 8), 11);
        assert_eq!(set_of(&of, 1 << 13), 3963);
    }
}

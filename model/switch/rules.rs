//! The ternary table: of the rules that a key matches, the lowest numbered
//! has its action done.

use super::wire::{Action, Counts, Rule};

#[derive(Debug)]
pub(super) struct Rules {
    rules: Vec<Option<Rule>>,
    /// Kept when a rule is deleted, and cleared when one is set.
    counts: Vec<Counts>,
}

impl Rules {
    pub(super) fn new(rules: u16) -> Self {
        let rules = usize::from(rules);
        Self {
            rules: vec![None; rules],
            counts: vec![Counts::default(); rules],
        }
    }

    pub(super) fn set(&mut self, index: u16, rule: Rule) {
        self.rules[usize::from(index)] = Some(rule);
        self.counts[usize::from(index)] = Counts::default();
    }

    pub(super) fn delete(&mut self, index: u16) {
        self.rules[usize::from(index)] = None;
    }

    pub(super) fn counts(&self, index: u16) -> Counts {
        self.counts[usize::from(index)]
    }

    /// The action for a frame of `key`, which its rule counts.
    pub(super) fn take(&mut self, key: &[u8], frame_bytes: usize) -> Option<Action> {
        let mut rules = self.rules.iter().enumerate();
        let (index, action) = rules
            .find_map(|(i, r)| r.as_ref().filter(|r| r.matches(key)).map(|r| (i, r.action)))?;
        self.counts[index].add(frame_bytes);
        Some(action)
    }
}

impl Rule {
    fn matches(&self, key: &[u8]) -> bool {
        let mut bytes = key.iter().zip(&self.key).zip(&self.mask);
        bytes.all(|((key, rule), mask)| (key ^ rule) & mask == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(key: [u8; 2], mask: [u8; 2], chain: u8) -> Rule {
        let action = Action::Connection { zone: 0, chain };
        Rule {
            key: key.to_vec(),
            mask: mask.to_vec(),
            action,
        }
    }

    const fn chain(chain: u8) -> Option<Action> {
        Some(Action::Connection { zone: 0, chain })
    }

    #[test]
    fn the_lowest_numbered_match_wins_and_counts() {
        let mut t = Rules::new(4);
        t.set(3, rule([0, 0], [0, 0], 3));
        t.set(1, rule([0x50, 7], [0xf0, 0xff], 1));
        assert_eq!(t.take(&[0x5a, 7], 100), chain(1), "where its mask is set");
        assert_eq!(t.take(&[0x6a, 7], 60), chain(3));
        assert_eq!(t.take(&[0x5a, 6], 60), chain(3));
        assert_eq!(
            t.counts(1),
            Counts {
                packets: 1,
                bytes: 100
            }
        );
        assert_eq!(
            t.counts(3),
            Counts {
                packets: 2,
                bytes: 120
            }
        );
    }

    #[test]
    fn counts_outlive_a_rule_until_another_is_set() {
        let mut t = Rules::new(2);
        t.set(0, rule([0, 0], [0, 0], 1));
        t.take(&[0, 0], 64);
        t.delete(0);
        assert_eq!(t.take(&[0, 0], 64), None);
        assert_eq!(
            t.counts(0),
            Counts {
                packets: 1,
                bytes: 64
            }
        );
        t.set(0, rule([0, 0], [0, 0], 1));
        assert_eq!(t.counts(0), Counts::default());
    }
}

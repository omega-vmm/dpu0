//! The commands of the eSwitch manager's controlq, and their replies.

use super::super::Sizes;
use super::parser::select_fits;
use super::{
    Action, Counts, EDIT_BYTES, Edit, EntryAction, KEYSETS, Keyset, MAX_SETS_LOG2, Match,
    ROW_BYTES, Row, Select, u16_at, u64_at,
};

/// Classes of command.
const RULES: u8 = 0;
const EXACT: u8 = 1;
const PARSER: u8 = 2;
const KEYSET: u8 = 3;
const EDIT: u8 = 4;
const MEMORY: u8 = 5;

/// What is done, of each class.
const SET: u8 = 0;
const DEL: u8 = 1;
const READ: u8 = 2;
const COMMIT: u8 = 3;

/// A frame whose key is `key` where `mask` is set is to have `action`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub key: Vec<u8>,
    pub mask: Vec<u8>,
    pub action: Action,
}

/// A command. Its first bytes are its class, what is done, and the number of
/// what it is done to, 2 bytes; the rest is, by class:
///
/// | | bytes 4- |
/// |----------------|---------------------------------------------------|
/// | `SetRule`      | an [`Action`], the key, and the mask              |
/// | `SetEntry`     | the action's 2 bytes, the table, and the value    |
/// | `SetRow`       | a [`Row`]                                         |
/// | `Commit`       | the [`Select`] of a frame's first header          |
/// | `SetKeyset`    | a [`Keyset`]                                      |
/// | `SetEdit`      | an [`Edit`]                                       |
/// | `UseMemory`    | 4 bytes of anything, and the address              |
/// | `Release`, `ReadMatch` | 2 bytes of anything, the table, and the value |
///
/// where `SetEntry` has its edit for a number, and `UseMemory` the log2 of the
/// sets. Bytes past a command's own are of no account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    SetRule {
        index: u16,
        rule: Rule,
    },
    DeleteRule {
        index: u16,
    },
    ReadRule {
        index: u16,
    },

    /// Puts a match in the chip's own exact table, where that has a place.
    SetEntry {
        matches: Match,
        action: EntryAction,
    },
    DeleteEntry {
        index: u16,
    },
    ReadEntry {
        index: u16,
    },

    /// These are of the program not in use, which `Commit` swaps in.
    SetRow {
        index: u16,
        row: Row,
    },
    DeleteRow {
        index: u16,
    },
    SetKeyset {
        index: u16,
        keyset: Keyset,
    },
    DeleteKeyset {
        index: u16,
    },
    Commit {
        select: Select,
    },

    SetEdit {
        index: u16,
        edit: Edit,
    },
    DeleteEdit {
        index: u16,
    },

    /// Has the exact table be in memory from now on.
    UseMemory {
        sets_log2: u16,
        base: u64,
    },
    /// Has the switch let go of what it knows of a match's entry in memory.
    Release {
        matches: Match,
    },
    /// Reads what the switch has counted for one and not yet written there.
    ReadMatch {
        matches: Match,
    },
}

impl Command {
    /// None if it is no command, or is cut short, or is past the chip's sizes.
    pub fn decode(b: &[u8], sizes: &Sizes) -> Option<Self> {
        let (&[class, command, lo, hi], args) = b.split_first_chunk()?;
        let number = u16::from_le_bytes([lo, hi]);
        let index = |past: u16| (number < past).then_some(number);
        Some(match (class, command) {
            (RULES, SET) => Self::SetRule {
                index: index(sizes.rules)?,
                rule: Rule::decode(args, sizes)?,
            },
            (RULES, DEL) => Self::DeleteRule {
                index: index(sizes.rules)?,
            },
            (RULES, READ) => Self::ReadRule {
                index: index(sizes.rules)?,
            },

            (EXACT, SET) => {
                let matches = decode_match(args, sizes)?;
                let action = EntryAction::decode(args[0], args[1], number)?;
                let fits = match action {
                    EntryAction::Forward(f) => f.fits(sizes),
                    EntryAction::Drop | EntryAction::Next { .. } => number == 0,
                };
                fits.then_some(Self::SetEntry { matches, action })?
            }
            (EXACT, DEL) => Self::DeleteEntry {
                index: index(sizes.exact_entries)?,
            },
            (EXACT, READ) => Self::ReadEntry {
                index: index(sizes.exact_entries)?,
            },

            (PARSER, SET) => Self::SetRow {
                index: index(sizes.parse_rows)?,
                row: Row::decode(args.first_chunk::<ROW_BYTES>()?, sizes.key_bytes)?,
            },
            (PARSER, DEL) => Self::DeleteRow {
                index: index(sizes.parse_rows)?,
            },
            (PARSER, COMMIT) => {
                let select = *args.first_chunk()?;
                select_fits(select).then_some(Self::Commit { select })?
            }

            (KEYSET, SET) => Self::SetKeyset {
                index: index(KEYSETS as u16)?,
                keyset: Keyset::decode(args.get(..2 * sizes.exact_bytes)?, sizes.key_bytes)?,
            },
            (KEYSET, DEL) => Self::DeleteKeyset {
                index: index(KEYSETS as u16)?,
            },

            // Edit 0 is none, and stays so.
            (EDIT, SET) if number != 0 => Self::SetEdit {
                index: index(sizes.edits)?,
                edit: Edit::decode(args.first_chunk::<EDIT_BYTES>()?)?,
            },
            (EDIT, DEL) if number != 0 => Self::DeleteEdit {
                index: index(sizes.edits)?,
            },

            (MEMORY, SET) => {
                let base = u64_at(args.get(..12)?, 4);
                let fits = number <= MAX_SETS_LOG2 && base.is_multiple_of(4096);
                fits.then_some(Self::UseMemory {
                    sets_log2: number,
                    base,
                })?
            }
            (MEMORY, DEL) => Self::Release {
                matches: decode_match(args, sizes)?,
            },
            (MEMORY, READ) => Self::ReadMatch {
                matches: decode_match(args, sizes)?,
            },
            _ => return None,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let of = |class: u8, command: u8, number: u16, args: &[u8]| {
            let [lo, hi] = number.to_le_bytes();
            [&[class, command, lo, hi], args].concat()
        };
        let with_match =
            |first: [u8; 2], m: &Match| [&first[..], &m.table.to_le_bytes(), &m.value].concat();
        match self {
            Self::SetRule { index, rule } => {
                let args = [&rule.action.encode()[..], &rule.key, &rule.mask].concat();
                of(RULES, SET, *index, &args)
            }
            Self::DeleteRule { index } => of(RULES, DEL, *index, &[]),
            Self::ReadRule { index } => of(RULES, READ, *index, &[]),
            Self::SetEntry { matches, action } => {
                let (action, edit) = action.encode();
                of(EXACT, SET, edit, &with_match(action, matches))
            }
            Self::DeleteEntry { index } => of(EXACT, DEL, *index, &[]),
            Self::ReadEntry { index } => of(EXACT, READ, *index, &[]),
            Self::SetRow { index, row } => of(PARSER, SET, *index, &row.encode()),
            Self::DeleteRow { index } => of(PARSER, DEL, *index, &[]),
            Self::Commit { select } => of(PARSER, COMMIT, 0, select),
            Self::SetKeyset { index, keyset } => of(KEYSET, SET, *index, &keyset.encode()),
            Self::DeleteKeyset { index } => of(KEYSET, DEL, *index, &[]),
            Self::SetEdit { index, edit } => of(EDIT, SET, *index, &edit.encode()),
            Self::DeleteEdit { index } => of(EDIT, DEL, *index, &[]),
            Self::UseMemory { sets_log2, base } => of(
                MEMORY,
                SET,
                *sets_log2,
                &[&[0; 4][..], &base.to_le_bytes()].concat(),
            ),
            Self::Release { matches } => of(MEMORY, DEL, 0, &with_match([0; 2], matches)),
            Self::ReadMatch { matches } => of(MEMORY, READ, 0, &with_match([0; 2], matches)),
        }
    }

    /// The bytes of its reply if it is carried out. With less room for them
    /// it is refused.
    pub const fn reply_bytes(&self) -> usize {
        1 + match self {
            Self::SetEntry { .. } => 2,
            Self::ReadRule { .. } | Self::ReadEntry { .. } | Self::ReadMatch { .. } => {
                Counts::BYTES
            }
            _ => 0,
        }
    }
}

impl Rule {
    fn decode(args: &[u8], sizes: &Sizes) -> Option<Self> {
        let (&action, rest) = args.split_first_chunk()?;
        let (key, rest) = rest.split_at_checked(sizes.key_bytes)?;
        let mask = rest.get(..sizes.key_bytes)?;
        let action = Action::decode(action)?;
        let fits = match action {
            Action::Forward(f) => f.fits(sizes),
            Action::Exact { keyset, .. } => usize::from(keyset) < KEYSETS,
            Action::Drop | Action::Connection { .. } => true,
        };
        fits.then(|| Self {
            key: key.to_vec(),
            mask: mask.to_vec(),
            action,
        })
    }
}

/// The table and the value, after two bytes that are not the match's.
fn decode_match(args: &[u8], sizes: &Sizes) -> Option<Match> {
    let args = args.get(..4 + sizes.exact_bytes)?;
    Some(Match {
        table: u16_at(args, 2),
        value: args[4..].to_vec(),
    })
}

/// What is written back for a command: its result, if it has one and was
/// carried out, and then `VIRTIO_NET_OK` or `VIRTIO_NET_ERR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Refused,
    Done,
    /// Where `SetEntry` put its match.
    Place(u16),
    Counts(Counts),
}

const OK: u8 = 0;
const ERR: u8 = 1;

impl Reply {
    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Refused => vec![ERR],
            Self::Done => vec![OK],
            Self::Place(index) => [&index.to_le_bytes()[..], &[OK]].concat(),
            Self::Counts(counts) => [&counts.encode()[..], &[OK]].concat(),
        }
    }

    /// None if it is no command's.
    pub fn decode(b: &[u8]) -> Option<Self> {
        match *b {
            [ERR] => Some(Self::Refused),
            [OK] => Some(Self::Done),
            [lo, hi, OK] => Some(Self::Place(u16::from_le_bytes([lo, hi]))),
            [ref counts @ .., OK] => Some(Self::Counts(Counts::decode(counts.try_into().ok()?))),
            _ => None,
        }
    }
}

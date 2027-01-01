//! What a rule, or an entry of the exact table, does with a frame.

use super::super::Sizes;
use super::u16_at;

const FORWARD: u8 = 0;
const DROP: u8 = 1;
const CONNECTION: u8 = 2;
const EXACT: u8 = 3;
const NEXT: u8 = 4;

/// To forward to each vport v of bit v in `vports`, its headers first edited
/// by edit number `edit`, unless that is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub vports: u8,
    pub edit: u16,
}

impl Forward {
    /// Whether it is to a vport there is, and by an edit there can be.
    pub(super) fn fits(self, sizes: &Sizes) -> bool {
        self.vports != 0 && u16::from(self.vports) >> sizes.vports == 0 && self.edit < sizes.edits
    }
}

/// A rule's action, 4 bytes:
///
/// | byte | forward          | drop | connection | exact              |
/// |------|------------------|------|------------|--------------------|
/// | 0    | 0                | 1    | 2          | 3, keyset << 4     |
/// | 1    | edit's low half  |      | chain      | chain              |
/// | 2    | vports           |      | zone       | table              |
/// | 3    | edit's high half |      | zone       | table              |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Forward(Forward),
    Drop,
    /// To go by its connection in `zone`, a table of the exact table, and the
    /// rules of `chain`. Without one, it takes the slow path.
    Connection {
        zone: u16,
        chain: u8,
    },
    /// To go by its entry in `table` of the exact table, by the bytes that
    /// `keyset` picks. That, or there being none, may lead to `chain`.
    Exact {
        keyset: u8,
        table: u16,
        chain: u8,
    },
}

impl Action {
    pub const BYTES: usize = 4;

    /// None if there is no such action. What it refers to may yet be past the
    /// chip's sizes.
    pub fn decode(b: [u8; Self::BYTES]) -> Option<Self> {
        let number = u16_at(&b, 2);
        Some(match (b[0] & 0xf, b[0] >> 4) {
            (FORWARD, 0) => Self::Forward(Forward {
                vports: b[2],
                edit: u16::from_le_bytes([b[1], b[3]]),
            }),
            (DROP, 0) => Self::Drop,
            (CONNECTION, 0) => Self::Connection {
                zone: number,
                chain: b[1],
            },
            (EXACT, keyset) => Self::Exact {
                keyset,
                table: number,
                chain: b[1],
            },
            _ => return None,
        })
    }

    pub fn encode(self) -> [u8; Self::BYTES] {
        let of = |action, data, number: u16| {
            let [lo, hi] = number.to_le_bytes();
            [action, data, lo, hi]
        };
        match self {
            Self::Forward(f) => {
                let [lo, hi] = f.edit.to_le_bytes();
                [FORWARD, lo, f.vports, hi]
            }
            Self::Drop => [DROP, 0, 0, 0],
            Self::Connection { zone, chain } => of(CONNECTION, chain, zone),
            Self::Exact {
                keyset,
                table,
                chain,
            } => of(EXACT | keyset << 4, chain, table),
        }
    }
}

/// What an entry of the exact table does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryAction {
    Forward(Forward),
    Drop,
    /// To be looked up again in the rule's chain, with this state.
    Next {
        state: u8,
    },
}

impl EntryAction {
    /// Of its two bytes, the action and its vports or state, and its edit,
    /// which is apart from them in a command and in memory alike.
    pub(super) const fn decode(action: u8, data: u8, edit: u16) -> Option<Self> {
        match action {
            FORWARD => Some(Self::Forward(Forward { vports: data, edit })),
            DROP => Some(Self::Drop),
            NEXT => Some(Self::Next { state: data }),
            _ => None,
        }
    }

    pub(super) const fn encode(self) -> ([u8; 2], u16) {
        match self {
            Self::Forward(f) => ([FORWARD, f.vports], f.edit),
            Self::Drop => ([DROP, 0], 0),
            Self::Next { state } => ([NEXT, state], 0),
        }
    }
}

/// What is looked up in the exact table: a value, in one of the many tables
/// that it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub table: u16,
    /// `exact_bytes` of it.
    pub value: Vec<u8>,
}

impl Match {
    /// The kernel's `crc32_le`, from 0, of the table's number and the value.
    /// Its low bits are the set of the table in memory that the match is in.
    pub fn hash(&self) -> u32 {
        let bytes = self
            .table
            .to_le_bytes()
            .into_iter()
            .chain(self.value.iter().copied());
        bytes.fold(0, |crc, byte| {
            (0..8).fold(crc ^ u32::from(byte), |c, _| {
                if c & 1 == 0 {
                    c >> 1
                } else {
                    c >> 1 ^ 0xedb8_8320
                }
            })
        })
    }
}

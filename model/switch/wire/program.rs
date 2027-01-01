//! A compiled P4 program, a .p4b file, as p4/dpu0-p4c writes it. The driver
//! takes it apart into commands: the switch itself never sees one.

use super::parser::select_fits;
use super::{Action, EDIT_BYTES, Edit, KEYSETS, Keyset, ROW_BYTES, Row, Select, u16_at};

const MAGIC: &[u8; 4] = b"DPU0";
const VERSION: u16 = 3;
const HEADER: usize = 52;
const NAME: usize = 32;

/// A program:
///
/// | bytes | | bytes | |
/// |-------|----------------------|-------|-------------------------------|
/// | 0-3   | "DPU0"               | 12-15 | the first header's select     |
/// | 4-5   | version 3            | 16-47 | name, then zeros              |
/// | 6-7   | rows                 | 48-49 | bytes of an exact table value |
/// | 8-9   | bytes of its key     | 50-51 | rules                         |
/// | 10-11 | steps it takes       |       |                               |
///
/// and then its rows, keysets 1 and on, and rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub key_bytes: u16,
    pub exact_bytes: u16,
    pub steps: u16,
    pub select: Select,
    pub rows: Vec<Row>,
    pub keysets: [Keyset; KEYSETS - 1],
    pub rules: Vec<ProgramRule>,
}

/// A rule of the program's own, to go after all others: its action, its edit,
/// zeros if none, its key and its mask. The driver numbers the edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramRule {
    pub action: Action,
    pub edit: Edit,
    pub key: Vec<u8>,
    pub mask: Vec<u8>,
}

impl Program {
    /// None if it is not a whole program of this version.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (header, rest) = b.split_at_checked(HEADER)?;
        if &header[..4] != MAGIC || u16_at(header, 4) != VERSION {
            return None;
        }
        let [rows, key_bytes, steps] = [6, 8, 10].map(|at| u16_at(header, at));
        let [exact_bytes, rules] = [48, 50].map(|at| u16_at(header, at));
        let key = usize::from(key_bytes);
        let keyset_bytes = 2 * usize::from(exact_bytes);
        let rule_bytes = Action::BYTES + EDIT_BYTES + 2 * key;

        let (row_data, rest) = rest.split_at_checked(usize::from(rows) * ROW_BYTES)?;
        let (keyset_data, rule_data) = rest.split_at_checked((KEYSETS - 1) * keyset_bytes)?;
        if rule_data.len() != usize::from(rules) * rule_bytes {
            return None;
        }
        let name = header[16..16 + NAME].split(|&c| c == 0).next()?;
        let select = *header[12..].first_chunk()?;
        let keyset =
            |i: usize| Keyset::decode(&keyset_data[i * keyset_bytes..][..keyset_bytes], key);
        select_fits(select).then_some(Self {
            name: String::from_utf8(name.to_vec()).ok()?,
            key_bytes,
            exact_bytes,
            steps,
            select,
            rows: row_data
                .chunks_exact(ROW_BYTES)
                .map(|b| Row::decode(b.first_chunk()?, key))
                .collect::<Option<_>>()?,
            keysets: [keyset(0)?, keyset(1)?, keyset(2)?],
            rules: rule_data
                .chunks_exact(rule_bytes)
                .map(ProgramRule::decode)
                .collect::<Option<_>>()?,
        })
    }

    /// Panics if the name is longer than 32 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for n in [VERSION, self.rows.len() as u16, self.key_bytes, self.steps] {
            out.extend(n.to_le_bytes());
        }
        out.extend(self.select);
        let mut name = [0; NAME];
        name[..self.name.len()].copy_from_slice(self.name.as_bytes());
        out.extend(name);
        out.extend(self.exact_bytes.to_le_bytes());
        out.extend((self.rules.len() as u16).to_le_bytes());
        out.extend(self.rows.iter().flat_map(Row::encode));
        out.extend(self.keysets.iter().flat_map(Keyset::encode));
        for rule in &self.rules {
            out.extend(rule.action.encode());
            out.extend(rule.edit.encode());
            out.extend(&rule.key);
            out.extend(&rule.mask);
        }
        out
    }
}

impl ProgramRule {
    fn decode(b: &[u8]) -> Option<Self> {
        let (&action, rest) = b.split_first_chunk()?;
        let (edit, rest) = rest.split_first_chunk::<EDIT_BYTES>()?;
        let (key, mask) = rest.split_at(rest.len() / 2);
        Some(Self {
            action: Action::decode(action)?,
            edit: Edit::decode(edit)?,
            key: key.to_vec(),
            mask: mask.to_vec(),
        })
    }
}

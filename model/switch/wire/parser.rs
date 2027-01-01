//! The parser's program: its rows, and the keysets that go with it.

use super::HEAD;

/// The bytes of a header that a row can match or copy.
pub const WINDOW: usize = 32;
pub const FIELDS: usize = 4;
pub const ROW_BYTES: usize = 32;
/// The headers of a frame that an edit can name. Layer 0 is its start.
pub const LAYERS: usize = 4;
/// The keysets of a program. Number 0 is, from reset, a connection's.
pub const KEYSETS: usize = 4;

const STATES: u8 = 16;
const DONE: u8 = 1 << 0;
const SLOW: u8 = 1 << 1;
const IHL: u8 = 1 << 2;

/// The four bytes of a header that the rows of its state match.
pub type Select = [u8; 4];

/// Whether each byte of `select` is in the window.
pub(super) fn select_fits(select: Select) -> bool {
    select.iter().all(|&at| usize::from(at) < WINDOW)
}

/// A row, 32 bytes:
///
/// | bytes | | bytes | |
/// |-------|----------------------|-------|------------------------------|
/// | 0     | `DONE \| SLOW \| IHL`| 12    | need                         |
/// | 1     | state                | 13    | layer, or 0                  |
/// | 2     | next                 | 14-15 | flags                        |
/// | 3     | advance              | 16-19 | select                       |
/// | 4-7   | value                | 20-31 | four fields: src, dst and len|
/// | 8-11  | mask                 |       |                              |
///
/// It is taken in state `state`, with `need` bytes of the frame's head left,
/// by a header whose selected bytes are `value` where `mask` is set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub state: u8,
    pub value: [u8; 4],
    pub mask: [u8; 4],
    pub need: u8,
    /// The frame is one that conntrack must see.
    pub slow: bool,
    /// The layer that this header is, or 0 for none.
    pub layer: u8,
    /// Set in the key's `FLAGS` and `FLAGS2`.
    pub flags: [u8; 2],
    /// Copied to the key. No two may write the same byte.
    pub fields: [Field; FIELDS],
    /// Nothing is left to parse.
    pub done: bool,
    /// Else the next header is `advance` bytes on, and, with `ihl`, four times
    /// the low half of this one's first byte more.
    pub advance: u8,
    pub ihl: bool,
    /// It is parsed in this state, whose rows match these bytes of it.
    pub next: u8,
    pub select: Select,
}

/// `len` bytes, from byte `src` of the header to byte `dst` of the key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Field {
    pub src: u8,
    pub dst: u8,
    pub len: u8,
}

impl Row {
    /// None if it reaches past the head, the window, the key or the states.
    pub fn decode(b: &[u8; ROW_BYTES], key_bytes: usize) -> Option<Self> {
        let mut row = Self {
            done: b[0] & DONE != 0,
            slow: b[0] & SLOW != 0,
            ihl: b[0] & IHL != 0,
            state: b[1],
            next: b[2],
            advance: b[3],
            value: [b[4], b[5], b[6], b[7]],
            mask: [b[8], b[9], b[10], b[11]],
            need: b[12],
            layer: b[13],
            flags: [b[14], b[15]],
            select: [b[16], b[17], b[18], b[19]],
            fields: Default::default(),
        };
        for (field, b) in row.fields.iter_mut().zip(b[20..].chunks_exact(3)) {
            *field = Field {
                src: b[0],
                dst: b[1],
                len: b[2],
            };
        }
        let fits = b[0] & !(DONE | SLOW | IHL) == 0
            && row.state < STATES
            && row.next < STATES
            && usize::from(row.advance) < HEAD
            && usize::from(row.need) <= HEAD
            && usize::from(row.layer) < LAYERS
            && select_fits(row.select)
            && row.fields.iter().all(|f| f.fits(key_bytes));
        fits.then_some(row)
    }

    pub fn encode(&self) -> [u8; ROW_BYTES] {
        let mut out = [0; ROW_BYTES];
        let flag = |on, flag| if on { flag } else { 0 };
        out[0] = flag(self.done, DONE) | flag(self.slow, SLOW) | flag(self.ihl, IHL);
        out[1..4].copy_from_slice(&[self.state, self.next, self.advance]);
        out[4..8].copy_from_slice(&self.value);
        out[8..12].copy_from_slice(&self.mask);
        out[12..14].copy_from_slice(&[self.need, self.layer]);
        out[14..16].copy_from_slice(&self.flags);
        out[16..20].copy_from_slice(&self.select);
        for (to, f) in out[20..].chunks_exact_mut(3).zip(self.fields) {
            to.copy_from_slice(&[f.src, f.dst, f.len]);
        }
        out
    }
}

impl Field {
    fn fits(self, key_bytes: usize) -> bool {
        let [src, dst, len] = [self.src, self.dst, self.len].map(usize::from);
        src < WINDOW && dst < key_bytes && src + len <= WINDOW && dst + len <= key_bytes
    }
}

/// How a value of the exact table is made from a key, a byte of it each. Its
/// bytes are every `from`, and then every `mask`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyset(pub Vec<Pick>);

/// The bits `mask` of byte `from` of the key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pick {
    pub from: u8,
    pub mask: u8,
}

impl Keyset {
    /// Of `b`, a whole keyset. None if it picks a byte past the key.
    pub fn decode(b: &[u8], key_bytes: usize) -> Option<Self> {
        let (froms, masks) = b.split_at(b.len() / 2);
        let pick = |(&from, &mask)| (usize::from(from) < key_bytes).then_some(Pick { from, mask });
        froms
            .iter()
            .zip(masks)
            .map(pick)
            .collect::<Option<_>>()
            .map(Self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let froms = self.0.iter().map(|p| p.from);
        froms.chain(self.0.iter().map(|p| p.mask)).collect()
    }
}

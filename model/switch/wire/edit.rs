//! A header edit: what is done to the headers of a frame that is forwarded.

use super::{HEAD, LAYERS};

pub const WRITES: usize = 4;
/// The bytes of an edit's own data.
pub const EDIT_DATA: usize = 24;
pub const EDIT_BYTES: usize = 4 + 4 * WRITES + EDIT_DATA;

const COPY: u8 = 1 << 0;
const ADD: u8 = 1 << 1;

/// An edit, 44 bytes:
///
/// | bytes | |
/// |-------|--------------------------------------------------|
/// | 0     | 1 if an IPv4 checksum is to be made up           |
/// | 1     | the layer that it is in                          |
/// | 2-3   | 0                                                |
/// | 4-19  | four writes, 4 bytes each: how, dst, len and src |
/// | 20-43 | data                                             |
///
/// where a write's first byte is `COPY | ADD`, the layer it writes in bits 4
/// and 5, and the layer it copies from in bits 6 and 7.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edit {
    /// The layer whose IPv4 checksum is to follow what is written to it.
    pub checksum: Option<u8>,
    /// No two may write the same byte.
    pub writes: [Write; WRITES],
    pub data: [u8; EDIT_DATA],
}

/// A write of `len` bytes, or none if 0, from byte `dst` of the header that is
/// layer `layer`. A frame without that layer, or that it copies from, goes
/// without the write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Write {
    pub layer: u8,
    pub dst: u8,
    pub len: u8,
    pub source: Source,
    /// The first byte of the source.
    pub src: u8,
    /// Each byte is added to the one there, without a carry to the next.
    pub add: bool,
}

/// Where a write's bytes are from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Source {
    /// The edit's data.
    #[default]
    Data,
    /// A layer's header, as the frame came.
    Layer(u8),
}

impl Edit {
    /// None if it reaches past a frame's head, its data or the last layer.
    pub fn decode(b: &[u8; EDIT_BYTES]) -> Option<Self> {
        if b[0] > 1 || usize::from(b[1]) >= LAYERS || b[2..4] != [0, 0] {
            return None;
        }
        let mut edit = Self {
            checksum: (b[0] == 1).then_some(b[1]),
            data: b[20..].try_into().expect("the data's length"),
            ..Self::default()
        };
        for (write, b) in edit.writes.iter_mut().zip(b[4..20].chunks_exact(4)) {
            *write = Write::decode([b[0], b[1], b[2], b[3]])?;
        }
        Some(edit)
    }

    pub fn encode(&self) -> [u8; EDIT_BYTES] {
        let mut out = [0; EDIT_BYTES];
        if let Some(layer) = self.checksum {
            (out[0], out[1]) = (1, layer);
        }
        for (to, write) in out[4..20].chunks_exact_mut(4).zip(self.writes) {
            to.copy_from_slice(&write.encode());
        }
        out[20..].copy_from_slice(&self.data);
        out
    }
}

impl Write {
    fn decode([how, dst, len, src]: [u8; 4]) -> Option<Self> {
        let copy = how & COPY != 0;
        let end = |from: u8| usize::from(from) + usize::from(len);
        let source_bytes = if copy { HEAD } else { EDIT_DATA };
        let fits = usize::from(dst) < HEAD
            && usize::from(len) < HEAD
            && end(dst) <= HEAD
            && end(src) <= source_bytes;
        (how & 0b1100 == 0 && fits).then_some(Self {
            layer: how >> 4 & 3,
            dst,
            len,
            source: if copy {
                Source::Layer(how >> 6)
            } else {
                Source::Data
            },
            src,
            add: how & ADD != 0,
        })
    }

    const fn encode(self) -> [u8; 4] {
        let source = match self.source {
            Source::Data => 0,
            Source::Layer(from) => COPY | from << 6,
        };
        let add = if self.add { ADD } else { 0 };
        [source | add | self.layer << 4, self.dst, self.len, self.src]
    }
}

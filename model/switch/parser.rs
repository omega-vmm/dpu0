//! The parser: a frame's key, and where its headers are, by a program that is
//! loaded at run time. Its keysets then pick values of the exact table from
//! the key.
//!
//! There are two programs. Commands write the one not in use, and a commit
//! swaps the two, so that no frame sees one half written.

use super::wire::{HEAD, KEYSETS, Keyset, LAYERS, Pick, Row, Select, WINDOW, key};
use super::{Sizes, reset_program};

/// Where each layer's header starts in a frame's head, if it has one.
pub(super) type Layers = [Option<u8>; LAYERS];

/// A frame's head: its first bytes, and zeros past its end.
pub(super) fn head(frame: &[u8]) -> [u8; HEAD] {
    let mut head = [0; HEAD];
    let len = frame.len().min(HEAD);
    head[..len].copy_from_slice(&frame[..len]);
    head
}

#[derive(Debug)]
pub(super) struct Parsed {
    pub(super) key: Vec<u8>,
    pub(super) layers: Layers,
    /// It is a TCP segment that opens or closes its connection, or may be one.
    pub(super) slow: bool,
}

#[derive(Debug)]
struct Program {
    rows: Vec<Option<Row>>,
    keysets: [Keyset; KEYSETS],
}

#[derive(Debug)]
pub(super) struct Parser {
    key_bytes: usize,
    steps: u16,
    in_use: Program,
    spare: Program,
    /// Of a frame's first header.
    select: Select,
}

impl Parser {
    pub(super) fn new(sizes: &Sizes) -> Self {
        let program = |rows: Vec<Row>| {
            let mut rows: Vec<_> = rows.into_iter().map(Some).collect();
            rows.resize(usize::from(sizes.parse_rows), None);
            let nothing = || nothing(sizes.exact_bytes);
            let keysets = [
                connection(sizes.exact_bytes),
                nothing(),
                nothing(),
                nothing(),
            ];
            Program { rows, keysets }
        };
        Self {
            key_bytes: sizes.key_bytes,
            steps: sizes.parse_steps,
            in_use: program(reset_program::rows()),
            spare: program(Vec::new()),
            select: reset_program::SELECT,
        }
    }

    pub(super) fn set_row(&mut self, index: u16, row: Option<Row>) {
        self.spare.rows[usize::from(index)] = row;
    }

    /// Without one, the keyset picks nothing.
    pub(super) fn set_keyset(&mut self, index: u16, keyset: Option<Keyset>) {
        let keyset_bytes = self.spare.keysets[0].0.len();
        self.spare.keysets[usize::from(index)] = keyset.unwrap_or_else(|| nothing(keyset_bytes));
    }

    pub(super) fn commit(&mut self, select: Select) {
        std::mem::swap(&mut self.in_use, &mut self.spare);
        self.select = select;
    }

    /// The value that keyset `keyset` picks from `key`.
    pub(super) fn value(&self, keyset: u8, key: &[u8]) -> Vec<u8> {
        let picks = &self.in_use.keysets[usize::from(keyset)].0;
        picks
            .iter()
            .map(|p| key[usize::from(p.from)] & p.mask)
            .collect()
    }

    /// Goes from header to header by the first row that matches each, until
    /// one is done, none matches, or the steps run out.
    pub(super) fn parse(&self, vport: u8, frame: &[u8]) -> Parsed {
        let mut out = Parsed {
            key: vec![0; self.key_bytes],
            layers: [Some(0), None, None, None],
            slow: false,
        };
        // The header's bytes, with zeros past the head, where it starts, and
        // how much of it the frame has.
        let mut header = head(frame);
        let mut at = 0;
        let mut left = frame.len().min(HEAD);
        let (mut state, mut select) = (0, self.select);
        for _ in 0..self.steps {
            let mut rows = self.in_use.rows.iter().flatten();
            let Some(row) = rows.find(|r| r.takes(state, select, &header, left)) else {
                break;
            };
            row.fill(&header, &mut out.key);
            out.slow |= row.slow;
            if row.layer != 0 {
                out.layers[usize::from(row.layer)] = Some(at);
            }
            if row.done {
                break;
            }
            let options = if row.ihl { 4 * (header[0] & 0xf) } else { 0 };
            let advance = usize::from(row.advance + options);
            header.copy_within(advance.min(HEAD).., 0);
            header[HEAD.saturating_sub(advance)..].fill(0);
            // A header past the head has no bytes left. That a row may mark
            // one all the same, where it wraps to, is the program's mistake.
            at = ((usize::from(at) + advance) % HEAD) as u8;
            left = left.saturating_sub(advance);
            (state, select) = (row.next, row.select);
        }
        // Which no row has a say in.
        out.key[key::VPORT] = vport;
        out.key[key::CHAIN] = 0;
        out.key[key::STATE] = 0;
        out
    }
}

impl Row {
    fn takes(&self, state: u8, select: Select, header: &[u8; HEAD], left: usize) -> bool {
        let mut bytes = select.iter().zip(self.value).zip(self.mask);
        self.state == state
            && left >= usize::from(self.need)
            && bytes.all(|((&at, value), mask)| (header[usize::from(at)] ^ value) & mask == 0)
    }

    fn fill(&self, header: &[u8; HEAD], to: &mut [u8]) {
        let flags = [
            to[key::FLAGS] | self.flags[0],
            to[key::FLAGS2] | self.flags[1],
        ];
        for f in self.fields {
            let [src, dst, len] = [f.src, f.dst, f.len].map(usize::from);
            to[dst..dst + len].copy_from_slice(&header[..WINDOW][src..src + len]);
        }
        // A field does not write the flags.
        [to[key::FLAGS], to[key::FLAGS2]] = flags;
    }
}

fn nothing(bytes: usize) -> Keyset {
    Keyset(vec![Pick::default(); bytes])
}

/// A connection's protocol, addresses and ports.
fn connection(bytes: usize) -> Keyset {
    let mut keyset = nothing(bytes);
    let from = std::iter::once(key::IP_PROTO).chain(key::IP_SRC..key::IP_SRC + 12);
    for (pick, from) in keyset.0.iter_mut().zip(from) {
        *pick = Pick {
            from: from as u8,
            mask: 0xff,
        };
    }
    keyset
}

#[cfg(test)]
mod tests {
    use super::super::wire::Field;
    use super::*;

    /// A frame by hand: TCP from 10.0.0.2:4000 to 10.0.0.1:53, in a window of
    /// its own of Ethernet and IPv4.
    fn tcp(flags: u8) -> Vec<u8> {
        #[rustfmt::skip]
        let frame = [
            2, 0, 0, 0, 0, 0xa, 2, 0, 0, 0, 0, 0xee, 0x08, 0x00,
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
            0x0f, 0xa0, 0, 53, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0,
        ];
        frame.to_vec()
    }

    fn parser() -> Parser {
        Parser::new(&Sizes::default())
    }

    #[test]
    fn the_program_from_reset_fills_the_drivers_key() {
        let p = parser();
        let got = p.parse(2, &tcp(0x10));
        #[rustfmt::skip]
        let key = [
            2, 0b11, 2, 0, 0, 0, 0, 0xa, 2, 0, 0, 0, 0, 0xee, 0x08, 0x00,
            6, 0, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0x0f, 0xa0, 0, 53,
        ];
        assert_eq!(got.key, key);
        assert_eq!(got.layers, [Some(0), Some(14), Some(34), None]);
        assert!(!got.slow);
        let value = [6, 10, 0, 0, 2, 10, 0, 0, 1, 0x0f, 0xa0, 0, 53, 0, 0, 0];
        assert_eq!(p.value(0, &key), value, "a connection's");
        assert_eq!(p.value(1, &key), [0; 16]);
    }

    #[test]
    fn segments_that_open_or_close_a_connection_are_slow() {
        let slow = |f: &[u8]| parser().parse(1, f).slow;
        for (flags, is) in [
            (0x10, false),
            (0x18, false),
            (2, true),
            (0x11, true),
            (4, true),
        ] {
            assert_eq!(slow(&tcp(flags)), is, "flags {flags:#x}");
        }
        // Its flags are byte 13 of its header.
        assert!(slow(&tcp(0x10)[..34 + 13]), "one cut short before them");
        assert!(!slow(&tcp(0x10)[..34 + 14]));
    }

    #[test]
    fn arp_has_its_opcode_and_addresses() {
        let mut f = vec![0xff; 12];
        f.extend([
            0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 0xa, 10, 0, 0, 2,
        ]);
        f.extend([0, 0, 0, 0, 0, 0, 10, 0, 0, 1]);
        let key = parser().parse(1, &f).key;
        assert_eq!(key[key::FLAGS], key::ARP);
        assert_eq!(key[key::IP_PROTO], 1);
        assert_eq!(
            key[key::IP_SRC..key::IP_SRC + 8],
            [10, 0, 0, 2, 10, 0, 0, 1]
        );
        let key = parser().parse(1, &f[..41]).key;
        assert_eq!((key[key::FLAGS], key[key::IP_PROTO]), (0, 0), "cut short");
    }

    #[test]
    fn a_header_that_is_not_whole_is_not_parsed() {
        let mut whole = tcp(0x10);
        for (len, flags) in [(54, 3), (38, 3), (37, 1), (34, 1), (33, 0), (14, 0), (3, 0)] {
            whole.truncate(len);
            let parsed = parser().parse(1, &whole);
            assert_eq!(parsed.key[key::FLAGS], flags, "{len} bytes");
        }
    }

    /// A row that goes on for ever is stopped by the steps, or by the head's end.
    #[test]
    fn steps_and_the_head_bound_a_program() {
        let frame: Vec<u8> = (0..100).collect();
        let none = Field::default();
        let first = Field {
            src: 0,
            dst: 20,
            len: 1,
        };
        for (advance, last) in [(10, 30), (63, 63), (40, 40)] {
            let mut p = parser();
            let fields = [first, none, none, none];
            p.set_row(
                5,
                Some(Row {
                    need: 1,
                    advance,
                    layer: 1,
                    fields,
                    ..Row::default()
                }),
            );
            p.commit([0; 4]);
            let got = p.parse(1, &frame);
            assert_eq!(
                (got.key[20], got.layers[1]),
                (last, Some(last)),
                "by {advance}"
            );
        }
    }

    #[test]
    fn a_field_writes_no_flags_vport_chain_or_state() {
        let mut p = parser();
        let fields = [Field {
            src: 0,
            dst: 0,
            len: 20,
        }; 4];
        let row = Row {
            flags: [0x40, 0x80],
            fields,
            done: true,
            ..Row::default()
        };
        p.set_row(0, Some(row));
        p.commit([0; 4]);
        let key = p.parse(3, &[0xff; 64]).key;
        assert_eq!(key[..3], [3, 0x40, 0xff]);
        assert_eq!(key[16..21], [0xff, 0, 0, 0x80, 0]);
    }
}

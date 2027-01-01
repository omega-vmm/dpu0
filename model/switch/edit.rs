//! Header edits: what a rule or an entry has done to the frames it forwards.

use super::parser::{Layers, head};
use super::wire::{EDIT_DATA, Edit, HEAD, Source};

/// Where IPv4's checksum is in its header.
const CHECKSUM_AT: usize = 10;

impl Edit {
    /// Edits a frame whose headers start at `layers`. Every write is of the
    /// frame as it came, and none goes past its head. Offsets wrap there, as
    /// only a program that marks a layer past a frame's end can have them do.
    pub(super) fn apply(&self, frame: &mut [u8], layers: &Layers) {
        let start = |layer: u8| layers[usize::from(layer)].map(usize::from);
        let old = head(frame);
        let mut new = old;
        // The 16-bit words that are written in the checksum's layer.
        let mut summed = [false; HEAD / 2];
        for write in &self.writes {
            let Some(to) = start(write.layer) else {
                continue;
            };
            let source: Option<(&[u8], usize)> = match write.source {
                Source::Data => Some((&self.data, 0)),
                Source::Layer(from) => start(from).map(|from| (&old[..], from)),
            };
            let Some((bytes, from)) = source else {
                continue;
            };
            let (to, from) = (to + usize::from(write.dst), from + usize::from(write.src));
            for i in 0..usize::from(write.len).min(HEAD.saturating_sub(to)) {
                let byte = bytes[(from + i) % bytes.len()];
                new[to + i] = if write.add {
                    old[to + i].wrapping_add(byte)
                } else {
                    byte
                };
                summed[(to + i) / 2] |= self.checksum == Some(write.layer);
            }
        }
        if let Some(at) = self.checksum.and_then(start) {
            let (hi, lo) = ((at + CHECKSUM_AT) % HEAD, (at + CHECKSUM_AT + 1) % HEAD);
            let was = u16::from_be_bytes([new[hi], new[lo]]);
            [new[hi], new[lo]] = checksum(was, &old, &new, &summed).to_be_bytes();
        }
        let len = frame.len().min(HEAD);
        frame[..len].copy_from_slice(&new[..len]);
    }
}

/// The checksum `was`, made up for the words that changed, as RFC 1624 has it:
/// one that was wrong stays as wrong.
fn checksum(was: u16, old: &[u8; HEAD], new: &[u8; HEAD], changed: &[bool; HEAD / 2]) -> u16 {
    let word = |of: &[u8; HEAD], i: usize| u16::from_be_bytes([of[2 * i], of[2 * i + 1]]);
    let words = (0..HEAD / 2).filter(|&i| changed[i]);
    let more: u32 = words
        .map(|i| u32::from(word(new, i)) + u32::from(!word(old, i)))
        .sum();
    let mut sum = u32::from(!was) + more;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

const _: () = assert!(EDIT_DATA <= HEAD);

#[cfg(test)]
mod tests {
    use super::super::wire::Write;
    use super::*;

    const L3: u8 = 1;
    const LAYERS: Layers = [Some(0), Some(14), Some(34), None];

    /// RFC 1071's checksum, all of it, of the IPv4 header at byte 14.
    fn whole_checksum(f: &[u8]) -> u16 {
        let words = f[14..34].chunks(2).enumerate().filter(|(i, _)| *i != 5);
        let sum: u32 = words
            .map(|(_, w)| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        !((sum & 0xffff) as u16 + (sum >> 16) as u16)
    }

    /// The usual worked example of an IPv4 header, whose checksum is b861.
    #[rustfmt::skip]
    const FRAME: [u8; 34] = [
        2, 0, 0, 0, 0, 0xa, 2, 0, 0, 0, 0, 0xee, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61,
        0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];

    #[test]
    fn a_ttl_less_one_has_its_checksum_follow() {
        let mut data = [0; EDIT_DATA];
        data[3] = 0xff;
        let ttl = Write {
            layer: L3,
            dst: 8,
            len: 1,
            src: 3,
            add: true,
            ..Write::default()
        };
        let mut edit = Edit {
            checksum: Some(L3),
            data,
            ..Edit::default()
        };
        edit.writes[2] = ttl;
        let mut f = FRAME;
        edit.apply(&mut f, &LAYERS);
        let mut want = FRAME;
        // b861 and the 0100 that the header's sum is less.
        (want[22], want[24], want[25]) = (0x3f, 0xb9, 0x61);
        assert_eq!(f, want);
        assert_eq!(whole_checksum(&f), 0xb961);

        let mut wrong = FRAME;
        wrong[25] = 0x60;
        edit.apply(&mut wrong, &LAYERS);
        assert_eq!(wrong[24..26], [0xb9, 0x60], "as wrong as it was");
    }

    #[test]
    fn writes_are_of_the_frame_as_it_came() {
        // The two MAC addresses, swapped.
        let copy = |dst, src| Write {
            dst,
            src,
            len: 6,
            source: Source::Layer(0),
            ..Write::default()
        };
        let none = Write::default();
        let edit = Edit {
            writes: [copy(0, 6), copy(6, 0), none, none],
            ..Edit::default()
        };
        let mut f = FRAME;
        edit.apply(&mut f, &LAYERS);
        assert_eq!(f[..12], [2, 0, 0, 0, 0, 0xee, 2, 0, 0, 0, 0, 0xa]);
        assert_eq!(f[12..], FRAME[12..]);
    }

    #[test]
    fn a_write_of_a_layer_that_is_not_there_is_not_done() {
        let to = |layer, source| Write {
            layer,
            len: 4,
            source,
            ..Write::default()
        };
        let writes = [
            to(3, Source::Data),
            to(1, Source::Layer(3)),
            to(0, Source::Data),
            to(2, Source::Data),
        ];
        let edit = Edit {
            writes,
            data: [0xaa; EDIT_DATA],
            checksum: Some(3),
        };
        let mut f = FRAME;
        edit.apply(&mut f, &[Some(0), Some(14), Some(62), None]);
        assert_eq!(f[..4], [0xaa; 4]);
        assert_eq!(
            f[4..],
            FRAME[4..],
            "nor past the frame's end, or its head's"
        );
    }
}

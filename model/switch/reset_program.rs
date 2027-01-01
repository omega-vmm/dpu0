//! The parser's program from reset, which the driver's own rules are for:
//! Ethernet, then ARP, or IPv4 and its TCP or UDP. IPv4 with options has no
//! ports, nor has a fragment but the first.

use super::wire::{Field, Row, Select, key};

const ETHERNET: u8 = 0;
const IPV4: u8 = 1;
const TCP: u8 = 2;
const UDP: u8 = 3;
const ARP: u8 = 4;

/// The layers that it marks.
const L3: u8 = 1;
const L4: u8 = 2;

/// The EtherType, and the two bytes after the header: IPv4's version, or ARP's
/// hardware type.
pub(super) const SELECT: Select = [12, 13, 14, 15];
/// The version and length, the flags and fragment offset, and the protocol.
const SELECT_IPV4: Select = [0, 6, 7, 9];
/// TCP's flags.
const SELECT_TCP: Select = [13, 13, 13, 13];
/// ARP's protocol type and its addresses' lengths, from byte 2 of its header.
const SELECT_ARP: Select = [0, 1, 2, 3];

const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
/// More fragments, in the flags' byte.
const MORE: u8 = 0x20;

fn fields<const N: usize>(of: [(u8, usize, u8); N]) -> [Field; 4] {
    let mut fields = [Field::default(); 4];
    for (to, (src, dst, len)) in fields.iter_mut().zip(of) {
        *to = Field {
            src,
            dst: dst as u8,
            len,
        };
    }
    fields
}

pub(super) fn rows() -> Vec<Row> {
    let ethernet = Row {
        state: ETHERNET,
        fields: fields([
            (0, key::DST_MAC, 6),
            (6, key::SRC_MAC, 6),
            (12, key::ETHERTYPE, 2),
        ]),
        ..Row::default()
    };
    let ipv4 = Row {
        state: IPV4,
        layer: L3,
        fields: fields([
            (9, key::IP_PROTO, 1),
            (12, key::IP_SRC, 4),
            (16, key::IP_DST, 4),
        ]),
        ..Row::default()
    };
    let ports = Row {
        layer: L4,
        done: true,
        fields: fields([(0, key::SRC_PORT, 2), (2, key::DST_PORT, 2)]),
        ..Row::default()
    };
    let with_ports = |protocol, more, flags| Row {
        value: [5, more, 0, protocol],
        mask: [0x0f, 0x3f, 0xff, 0xff],
        need: 24,
        flags: [flags, 0],
        advance: 20,
        next: if protocol == PROTOCOL_TCP { TCP } else { UDP },
        select: SELECT_TCP,
        ..ipv4.clone()
    };
    let first = key::FRAG | key::FIRST_FRAG;
    let of_fragment = [0, 0x3f, 0xff, 0];
    vec![
        // IPv4, its header whole.
        Row {
            value: [0x08, 0x00, 0x40, 0],
            mask: [0xff, 0xff, 0xf0, 0],
            need: 34,
            flags: [key::IPV4, 0],
            advance: 14,
            next: IPV4,
            select: SELECT_IPV4,
            ..ethernet.clone()
        },
        // ARP for Ethernet, whole.
        Row {
            value: [0x08, 0x06, 0x00, 0x01],
            mask: [0xff; 4],
            need: 42,
            advance: 16,
            next: ARP,
            select: SELECT_ARP,
            ..ethernet.clone()
        },
        Row {
            done: true,
            ..ethernet
        },
        // TCP and UDP, whole and then a first fragment.
        with_ports(PROTOCOL_TCP, 0, key::L4),
        with_ports(PROTOCOL_UDP, 0, key::L4),
        with_ports(PROTOCOL_TCP, MORE, key::L4 | first),
        with_ports(PROTOCOL_UDP, MORE, key::L4 | first),
        // Other IPv4: no fragment, a first, and the rest.
        Row {
            mask: of_fragment,
            done: true,
            ..ipv4.clone()
        },
        Row {
            value: [0, MORE, 0, 0],
            mask: of_fragment,
            flags: [first, 0],
            done: true,
            ..ipv4.clone()
        },
        Row {
            flags: [key::FRAG, 0],
            done: true,
            ..ipv4
        },
        // TCP without SYN, FIN and RST; and with them, or cut short before its
        // flags, which conntrack must see.
        Row {
            state: TCP,
            mask: [0x07, 0, 0, 0],
            need: 14,
            ..ports.clone()
        },
        Row {
            state: TCP,
            slow: true,
            ..ports.clone()
        },
        Row {
            state: UDP,
            ..ports
        },
        // ARP for IPv4.
        Row {
            state: ARP,
            value: [0x08, 0x00, 6, 4],
            mask: [0xff; 4],
            flags: [key::ARP, 0],
            fields: fields([
                (5, key::IP_PROTO, 1),
                (12, key::IP_SRC, 4),
                (22, key::IP_DST, 4),
            ]),
            done: true,
            ..Row::default()
        },
    ]
}

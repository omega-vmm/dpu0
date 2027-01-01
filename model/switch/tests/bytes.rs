//! The wire formats, by bytes written by hand from driver/dpu.h and the chip's
//! documentation, so that an encoder and a decoder cannot be wrong together.

use super::super::wire::{EDIT_DATA, Field, Keyset, MemoryEntry, Pick, Row, Source, WRITES, Write};
use super::*;

/// Checks that `bytes` and `command` are each other's.
fn same(bytes: &[u8], command: &Command) {
    assert_eq!(command.encode(), bytes, "{command:?}");
    assert_eq!(
        Command::decode(bytes, &Sizes::default()).as_ref(),
        Some(command)
    );
}

fn rule(action: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 5, 0];
    bytes.extend(action);
    bytes.extend([0x11; 32]);
    bytes.extend([0xf0; 32]);
    bytes
}

#[test]
fn rules() {
    let of = |action| Command::SetRule {
        index: 5,
        rule: Rule {
            key: vec![0x11; 32],
            mask: vec![0xf0; 32],
            action,
        },
    };
    same(&rule([0, 0, 0b1001, 0]), &of(forward(&[0, 3])));
    same(&rule([0, 0x3f, 0b0010, 0]), &of(edited(&[1], 63)));
    same(&rule([1, 0, 0, 0]), &of(Action::Drop));
    same(
        &rule([2, 7, 0x34, 0x12]),
        &of(Action::Connection {
            zone: 0x1234,
            chain: 7,
        }),
    );
    same(
        &rule([0x23, 7, 1, 2]),
        &of(Action::Exact {
            keyset: 2,
            table: 0x0201,
            chain: 7,
        }),
    );
    same(&[0, 1, 15, 0], &Command::DeleteRule { index: 15 });
    same(&[0, 2, 15, 0], &Command::ReadRule { index: 15 });
    // An edit's high half is past the vports.
    let big = Sizes {
        edits: 1024,
        ..Sizes::default()
    };
    let Some(Command::SetRule { rule, .. }) = Command::decode(&rule([0, 2, 1, 3]), &big) else {
        panic!("a rule");
    };
    assert_eq!(rule.action, edited(&[0], 0x302));
}

#[test]
fn exact_entries() {
    let matches = Match {
        table: 0x0201,
        value: (0..16).collect(),
    };
    let with = |head: [u8; 8]| [&head[..], &matches.value].concat();
    let of = |action| Command::SetEntry {
        matches: matches.clone(),
        action,
    };
    let by = Forward {
        vports: 0b100,
        edit: 9,
    };
    same(
        &with([1, 0, 9, 0, 0, 0b100, 1, 2]),
        &of(EntryAction::Forward(by)),
    );
    same(&with([1, 0, 0, 0, 1, 0, 1, 2]), &of(EntryAction::Drop));
    same(
        &with([1, 0, 0, 0, 4, 0x5a, 1, 2]),
        &of(EntryAction::Next { state: 0x5a }),
    );
    same(&[1, 1, 0xff, 3], &Command::DeleteEntry { index: 1023 });
    same(&[1, 2, 0, 1], &Command::ReadEntry { index: 256 });

    same(
        &with([5, 1, 0, 0, 0, 0, 1, 2]),
        &Command::Release {
            matches: matches.clone(),
        },
    );
    same(
        &with([5, 2, 0, 0, 0, 0, 1, 2]),
        &Command::ReadMatch {
            matches: matches.clone(),
        },
    );
    let start = [
        5, 0, 14, 0, 0, 0, 0, 0, 0x00, 0x70, 0x56, 0x34, 0x12, 0, 0, 0,
    ];
    same(
        &start,
        &Command::UseMemory {
            sets_log2: 14,
            base: BASE,
        },
    );
}

#[test]
fn parser_rows_keysets_and_edits() {
    #[rustfmt::skip]
    let row = [
        2, 0, 3, 0, 0b101, 1, 2, 20, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x11, 24, 1, 3, 4,
        9, 6, 7, 31, 9, 16, 1, 12, 20, 8, 0, 0, 0, 0, 0, 0,
    ];
    let none = Field::default();
    let fields = [
        Field {
            src: 9,
            dst: 16,
            len: 1,
        },
        Field {
            src: 12,
            dst: 20,
            len: 8,
        },
        none,
        none,
    ];
    let want = Row {
        state: 1,
        value: [0xa, 0xb, 0xc, 0xd],
        mask: [0xe, 0xf, 0x10, 0x11],
        need: 24,
        slow: false,
        layer: 1,
        flags: [3, 4],
        fields,
        done: true,
        advance: 20,
        ihl: true,
        next: 2,
        select: [9, 6, 7, 31],
    };
    same(
        &row,
        &Command::SetRow {
            index: 3,
            row: want,
        },
    );
    same(&[2, 1, 31, 0], &Command::DeleteRow { index: 31 });
    same(
        &[2, 3, 0, 0, 12, 13, 14, 15],
        &Command::Commit {
            select: [12, 13, 14, 15],
        },
    );

    let mut keyset = vec![3, 0, 2, 0];
    keyset.extend(8..24);
    keyset.extend([0xfe; 16]);
    let picks = (8..24).map(|from| Pick { from, mask: 0xfe }).collect();
    same(
        &keyset,
        &Command::SetKeyset {
            index: 2,
            keyset: Keyset(picks),
        },
    );
    same(&[3, 1, 3, 0], &Command::DeleteKeyset { index: 3 });

    let mut edit = vec![4, 0, 7, 0, 1, 1, 0, 0];
    edit.extend([
        0,
        0,
        12,
        0,
        0b0001_0010,
        8,
        1,
        12,
        0b1001_0001,
        16,
        4,
        12,
        0,
        0,
        0,
        0,
    ]);
    edit.extend(100..124);
    let mut writes = [Write::default(); WRITES];
    writes[0] = Write {
        len: 12,
        ..Write::default()
    };
    writes[1] = Write {
        layer: 1,
        dst: 8,
        len: 1,
        src: 12,
        add: true,
        ..Write::default()
    };
    writes[2] = Write {
        layer: 1,
        dst: 16,
        len: 4,
        source: Source::Layer(2),
        src: 12,
        add: false,
    };
    let data: [u8; EDIT_DATA] = std::array::from_fn(|i| 100 + i as u8);
    same(
        &edit,
        &Command::SetEdit {
            index: 7,
            edit: Edit {
                checksum: Some(1),
                writes,
                data,
            },
        },
    );
    same(&[4, 1, 7, 0], &Command::DeleteEdit { index: 7 });
}

#[test]
fn replies() {
    let counts = Counts {
        packets: 3,
        bytes: 0x1234,
    };
    for (bytes, reply) in [
        (&[1][..], Reply::Refused),
        (&[0], Reply::Done),
        (&[0xff, 3, 0], Reply::Place(1023)),
        (
            &[3, 0, 0, 0, 0, 0, 0, 0, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0],
            Reply::Counts(counts),
        ),
    ] {
        assert_eq!(reply.encode(), bytes);
        assert_eq!(Reply::decode(bytes), Some(reply));
    }
    assert_eq!(Counts::IN_MEMORY.encode(), [0xff; 16]);
}

#[test]
fn entries_in_memory() {
    let mut bytes = [0; 64];
    bytes[..8].copy_from_slice(&[1, 0, 2, 3, 0, 0b110, 9, 0]);
    bytes[8..24].copy_from_slice(&[0x77; 16]);
    bytes[48] = 5;
    bytes[57] = 2;
    let entry = MemoryEntry {
        matches: Match {
            table: 9,
            value: vec![0x77; 16],
        },
        action: EntryAction::Forward(Forward {
            vports: 0b110,
            edit: 0x302,
        }),
        counts: Counts {
            packets: 5,
            bytes: 512,
        },
    };
    assert_eq!(entry.encode(), bytes);
    assert_eq!(MemoryEntry::decode(&bytes, 16), Some(entry));
    bytes[0] = 0;
    assert_eq!(MemoryEntry::decode(&bytes, 16), None, "none there");
}

/// By zlib's `crc32`, less the ones that it starts and ends with.
#[test]
fn a_match_hashes_as_the_kernels_crc() {
    let digits = Match {
        table: u16::from_le_bytes(*b"12"),
        value: b"3456789".to_vec(),
    };
    assert_eq!(digits.hash(), 0x2dfd_2d88);
    let [small, large] = configurations();
    let value = [17, 10, 0, 0, 2, 10, 0, 0, 1, 0x0f, 0xa0, 0, 53];
    let of = |sizes| Bench::new(sizes).of(9, &value).hash();
    assert_eq!((of(small), of(large)), (0x3ddc_65e5, 0x5cdb_701c));
}

/// Compiled programs are as p4/dpu0-p4c wrote them, and come back the same.
#[test]
fn compiled_programs() {
    for (image, name, rows, key_bytes, exact_bytes, steps) in [
        (
            &include_bytes!("../../../p4/ipv6.p4b")[..],
            "ipv6",
            8,
            52,
            0,
            4,
        ),
        (
            include_bytes!("../../../p4/router.p4b"),
            "router",
            5,
            20,
            5,
            2,
        ),
        (
            include_bytes!("../../../p4/switch.p4b"),
            "switch",
            6,
            22,
            8,
            3,
        ),
        (include_bytes!("../../../p4/vlan.p4b"), "vlan", 11, 20, 0, 4),
    ] {
        let program = Program::decode(image).expect(name);
        assert_eq!(program.name, name);
        assert_eq!(program.rows.len(), rows);
        let sizes = (program.key_bytes, program.exact_bytes, program.steps);
        assert_eq!(sizes, (key_bytes, exact_bytes, steps));
        assert_eq!(program.select, [12, 13, 0, 0]);
        assert_eq!(program.rules.len(), 1);
        assert_eq!(program.encode(), image, "{name}");
        assert_eq!(Program::decode(&image[1..]), None);
        assert_eq!(Program::decode(&image[..image.len() - 1]), None);
    }
    let router = Program::decode(include_bytes!("../../../p4/router.p4b")).unwrap();
    // IPv4 without options, marked as layer 1, from the file's hex dump.
    let row = &router.rows[2];
    assert_eq!(
        (row.state, row.layer, row.need, row.flags),
        (1, 1, 20, [0, 1])
    );
    let fields = [(8, 10, 1), (12, 2, 8), (0, 0, 0), (0, 0, 0)];
    assert_eq!(row.fields.map(|f| (f.src, f.dst, f.len)), fields);
    let by = Action::Exact {
        keyset: 1,
        table: 1,
        chain: 2,
    };
    assert_eq!(router.rules[0].action, by);
}

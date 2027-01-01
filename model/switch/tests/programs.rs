//! Programs loaded into the parser: by hand, and p4/'s as they are compiled.

use super::super::wire::{EDIT_DATA, Field, KEYSETS, Keyset, Pick, Row, Source, Write};
use super::frames::{A, B, UDP, ethernet, summed, tagged, udp, udp_with};
use super::*;

const VLAN: u8 = 1 << 0;
/// Where `vlan_program` has the tag.
const TAG: usize = key::ETHERTYPE;
const VLAN_SELECT: [u8; 4] = [12, 13, 0, 0];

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

/// UDP over IPv4, with its options, in a VLAN.
fn vlan_program() -> Vec<Row> {
    let ethernet = Row {
        value: [0x81, 0, 0, 0],
        mask: [0xff, 0xff, 0, 0],
        need: 18,
        flags: [0, VLAN],
        fields: fields([(0, key::DST_MAC, 12)]),
        advance: 14,
        next: 1,
        select: [2, 3, 0, 0],
        ..Row::default()
    };
    let tag = Row {
        state: 1,
        value: [0x08, 0, 0, 0],
        mask: [0xff, 0xff, 0, 0],
        need: 24,
        flags: [key::IPV4, 0],
        fields: fields([(0, TAG, 2)]),
        advance: 4,
        next: 2,
        select: [9, 0, 0, 0],
        ..Row::default()
    };
    let ipv4 = Row {
        state: 2,
        value: [UDP, 0, 0, 0],
        mask: [0xff, 0, 0, 0],
        need: 20,
        fields: fields([(9, key::IP_PROTO, 1), (12, key::IP_SRC, 8)]),
        ihl: true,
        next: 3,
        ..Row::default()
    };
    let ports = Row {
        state: 3,
        need: 4,
        flags: [key::L4, 0],
        fields: fields([(0, key::SRC_PORT, 4)]),
        done: true,
        ..Row::default()
    };
    vec![ethernet, tag, ipv4, ports]
}

impl Bench {
    /// Writes `rows` to the program not in use, and none past them.
    fn write_rows(&mut self, rows: Vec<Row>) {
        let mut rows = rows.into_iter();
        for index in 0..self.sizes.parse_rows {
            let row = rows.next().map(|row| Command::SetRow { index, row });
            self.done(&row.unwrap_or(Command::DeleteRow { index }));
        }
    }

    fn commit(&mut self, select: [u8; 4]) {
        self.done(&Command::Commit { select });
    }

    fn keyset(&mut self, index: u16, picks: &[(u8, u8)]) {
        let mut picks: Vec<_> = picks
            .iter()
            .map(|&(from, mask)| Pick { from, mask })
            .collect();
        picks.resize(self.sizes.exact_bytes, Pick::default());
        self.done(&Command::SetKeyset {
            index,
            keyset: Keyset(picks),
        });
    }
}

#[test]
fn a_program_loaded_is_in_use_from_its_commit_and_swaps_back() {
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        let dns = b.from(1).port(53);
        b.rule(
            0,
            dns.clone().with(key::FLAGS2, &[VLAN]).with(TAG, &[0, 7]),
            forward(&[0]),
        );
        b.rule(1, dns.with(key::FLAGS2, &[0]), forward(&[2]));
        let plain = udp([10, 0, 0, 1], 53);
        b.write_rows(vlan_program());
        assert_eq!(
            b.send(1, &tagged(&plain, 7)),
            slow(1, &tagged(&plain, 7)),
            "before"
        );
        for round in 0..2 {
            b.commit(VLAN_SELECT);
            // IPv4's options put the ports 4 and 8 bytes further on.
            for options in [0, 1, 2] {
                let f = tagged(&udp_with([10, 0, 0, 1], 53, options, 0), 7);
                assert_eq!(b.send(1, &f), to(&[0], &f), "round {round}");
            }
            for f in [
                plain.clone(),
                tagged(&plain, 8),
                tagged(&udp([10, 0, 0, 1], 54), 7),
            ] {
                assert_eq!(b.send(1, &f), slow(1, &f));
            }
            b.commit([12, 13, 14, 15]);
            assert_eq!(
                b.send(1, &plain),
                to(&[2], &plain),
                "the program from reset"
            );
        }
        b.commit(VLAN_SELECT);
        b.switch.reset_tables();
        b.rule(0, b.from(1).port(53), forward(&[0]));
        assert_eq!(b.send(1, &plain), to(&[0], &plain), "and after a reset");
    }
}

#[test]
fn parser_keyset_and_edit_commands_that_reach_too_far_are_refused() {
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        let (key, exact) = (sizes.key_bytes as u8, sizes.exact_bytes);
        let row = Command::SetRow {
            index: 0,
            row: vlan_program().remove(0),
        }
        .encode();
        let keyset = [&[3, 0, 1, 0][..], &vec![key - 1; exact], &vec![0xff; exact]].concat();
        let write = Write {
            dst: 40,
            len: 24,
            ..Write::default()
        };
        let writes = [write, Write::default(), Write::default(), Write::default()];
        let edit = Command::SetEdit {
            index: 1,
            edit: Edit {
                writes,
                ..Edit::default()
            },
        }
        .encode();
        let with = |of: &[u8], changes: &[(usize, u8)]| {
            let mut of = of.to_vec();
            changes.iter().for_each(|&(at, to)| of[at] = to);
            of
        };
        let [lo, hi] = sizes.edits.to_le_bytes();
        for (command, why) in [
            (
                with(&row, &[(2, sizes.parse_rows as u8)]),
                "a row past the program",
            ),
            (with(&row, &[(4, 1 << 3)]), "no flag"),
            (with(&row, &[(5, 16)]), "a state past the last"),
            (with(&row, &[(6, 16)]), "a next state past the last"),
            (with(&row, &[(7, 64)]), "an advance past the head"),
            (with(&row, &[(16, 65)]), "a need past the head"),
            (with(&row, &[(17, 4)]), "a layer past the last"),
            (with(&row, &[(20, 32)]), "a select past the window"),
            (with(&row, &[(24, 21)]), "a field past the window"),
            (with(&row, &[(25, key - 11)]), "a field past the key"),
            (
                with(&row, &[(25, key), (26, 0)]),
                "a field of nothing past the key",
            ),
            (with(&row, &[(26, 33)]), "a field longer than the window"),
            (row[..35].to_vec(), "a row cut short"),
            (vec![2, 2, 0, 0], "a read of a row"),
            (
                vec![2, 3, 0, 0, 12, 32, 0, 0],
                "a commit's select past the window",
            ),
            (vec![2, 3, 0, 0, 12, 13, 0], "a commit cut short"),
            (
                with(&keyset, &[(2, KEYSETS as u8)]),
                "a keyset past the last",
            ),
            (with(&keyset, &[(4, key)]), "a byte past the key"),
            (keyset[..keyset.len() - 1].to_vec(), "a keyset cut short"),
            (vec![3, 2, 0, 0], "a read of a keyset"),
            (vec![3, 3, 0, 0], "a commit of a keyset"),
            (with(&edit, &[(2, 0)]), "edit 0"),
            (with(&edit, &[(2, lo), (3, hi)]), "an edit past the last"),
            (with(&edit, &[(4, 2)]), "no flag of an edit's"),
            (with(&edit, &[(5, 4)]), "a checksum past the last layer"),
            (with(&edit, &[(6, 1)]), "bytes that are to be zero"),
            (with(&edit, &[(8, 1 << 2)]), "no flag of a write's"),
            (with(&edit, &[(9, 41)]), "a write past the head"),
            (with(&edit, &[(11, 1)]), "a write past the data"),
            (
                with(&edit, &[(8, 1), (11, 41)]),
                "a copy from past the head",
            ),
            (edit[..47].to_vec(), "an edit cut short"),
            (vec![4, 1, 0, 0], "edit 0 deleted"),
            (vec![4, 2, 1, 0], "a read of an edit"),
        ] {
            assert_eq!(b.raw(&command, 17), [1], "{why}");
        }
        for command in [&row, &keyset, &edit, &with(&edit, &[(8, 1), (11, 40)])] {
            assert_eq!(b.raw(command, 1), [0]);
        }
    }
}

/// Table 7 is of VLANs and MAC addresses, its bytes in an order of their own.
#[test]
fn an_exact_entry_forwards_drops_or_goes_on() {
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        b.write_rows(vlan_program());
        let (tag, dst) = (TAG as u8, key::DST_MAC as u8);
        let mut picks = vec![(tag + 1, 0xff), (tag, 0x0f)];
        picks.extend((dst..dst + 6).map(|at| (at, 0xff)));
        b.keyset(1, &picks);
        b.commit(VLAN_SELECT);
        let chain = |b: &Bench, chain| b.any().with(key::CHAIN, &[chain]);
        b.rule(
            0,
            chain(&b, 0),
            Action::Exact {
                keyset: 1,
                table: 7,
                chain: 3,
            },
        );
        b.rule(1, chain(&b, 3).with(key::STATE, &[0x5a]), forward(&[2]));
        b.rule(2, chain(&b, 3).with(key::STATE, &[0]), forward(&[3]));
        let of = |b: &Bench, table, i| b.of(table, &[7, 0, 2, 0, 0, 0, 0, i]);
        let next = |state| EntryAction::Next { state };
        let places = [
            b.entry(&of(&b, 7, 1), entry_forward(&[0, 2])),
            b.entry(&of(&b, 7, 2), EntryAction::Drop),
            b.entry(&of(&b, 7, 3), next(0x5a)),
            b.entry(&of(&b, 7, 4), next(0x5b)),
            b.entry(&of(&b, 8, 5), EntryAction::Drop),
        ];
        let frame = |i, vid| {
            let f = udp([10, 0, 0, 1], 53);
            tagged(&[&[2, 0, 0, 0, 0, i], &f[6..]].concat(), vid)
        };
        for (i, vid, want, why) in [
            (1, 7, Some(&[0, 2][..]), "forwarded"),
            (1, 0xe007, Some(&[0, 2]), "by any priority"),
            (2, 7, Some(&[]), "dropped"),
            (3, 7, Some(&[2]), "by its state"),
            (1, 8, Some(&[3]), "not there, and so by none"),
            (5, 7, Some(&[3]), "in another table"),
            (4, 7, None, "by no rule of its state"),
        ] {
            let f = frame(i, vid);
            let want = match want {
                Some([]) => vec![],
                Some(vports) => to(vports, &f),
                None => slow(1, &f),
            };
            assert_eq!(b.send(1, &f), want, "{why}");
        }
        assert_eq!(
            places.map(|at| b.entry_counts(at.unwrap()).0),
            [2, 1, 1, 1, 0]
        );
        assert_eq!([0, 1, 2].map(|i| b.rule_counts(i).0), [7, 1, 2]);
    }
}

/// A router's hop: the MAC addresses, and a TTL less one.
fn hop(dst: [u8; 6]) -> Edit {
    let mut edit = Edit {
        checksum: Some(1),
        ..Edit::default()
    };
    edit.data[..6].copy_from_slice(&dst);
    edit.data[6..12].copy_from_slice(&A);
    edit.data[12] = 0xff;
    edit.writes[0] = Write {
        len: 12,
        ..Write::default()
    };
    edit.writes[1] = Write {
        layer: 1,
        dst: 8,
        len: 1,
        src: 12,
        add: true,
        ..Write::default()
    };
    edit
}

fn routed(f: &[u8], dst: [u8; 6]) -> Vec<u8> {
    let mut out = [&dst[..], &A, &f[12..]].concat();
    out[22] -= 1;
    summed(out)
}

#[test]
fn an_edit_routes_a_frame_and_all_its_copies() {
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        let last = sizes.edits - 1;
        b.done(&Command::SetEdit {
            index: last,
            edit: hop(B),
        });
        b.rule(0, b.from(1).port(53), edited(&[0, 2], last));
        b.rule(
            1,
            b.from(1).port(54),
            Action::Exact {
                keyset: 1,
                table: 5,
                chain: 9,
            },
        );
        let by_entry = EntryAction::Forward(Forward {
            vports: 1,
            edit: last,
        });
        b.entry(&b.of(5, &[]), by_entry).unwrap();
        let mut f = summed(udp([10, 0, 0, 1], 53));
        f.extend([9; 200]);
        assert_eq!(b.send(1, &f), to(&[0, 2], &routed(&f, B)), "by a rule");
        let f = summed(udp([10, 0, 0, 1], 54));
        assert_eq!(b.send(1, &f), to(&[0], &routed(&f, B)), "by an entry");
        let g = summed(udp([10, 0, 0, 1], 55));
        assert_eq!(b.send(1, &g), slow(1, &g), "a miss, as it came");
        b.done(&Command::DeleteEdit { index: last });
        assert_eq!(b.send(1, &f), to(&[0], &f), "by none, once it is deleted");
    }
}

/// The sum of `f`'s 16-bit words, but for what is a multiple of 0xffff.
fn sum(f: &[u8]) -> u32 {
    let words = f
        .chunks_exact(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])));
    words.sum::<u32>() % 0xffff
}

/// Edits at random write what they say, a byte at a time; and a checksum is
/// such that the words written to its layer, and it, have the sum they had. A
/// copy from past the head has what is at its start, as tests/flow.rs has it.
#[test]
fn random_edits_write_what_they_say() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let options = rng.below(2) as u8;
        let layers = [0, 14, 34 + 4 * usize::from(options)];
        let mut edit = Edit {
            checksum: [None, Some(1)][rng.below(2)],
            ..Edit::default()
        };
        edit.data.fill_with(|| rng.below(256) as u8);
        let mut f = udp_with([10, rng.below(256) as u8, 0, 1], 53, options, 0);
        f[24..26].copy_from_slice(&[rng.below(256) as u8, rng.below(256) as u8]);
        f.extend((0..rng.below(60)).map(|i| i as u8));
        let mut want = f.clone();
        want.resize(f.len().max(64), 0);
        let was = want.clone();
        // The frame, if only what is written to IPv4 were.
        let mut ipv4 = was.clone();
        // The words written, each by one write; and never the checksum itself.
        let mut taken = [false; 32];
        taken[12] = true;
        for write in &mut edit.writes[..rng.below(5)] {
            let (copy, add) = (rng.below(3) == 0, rng.below(3) == 0);
            let len = 1 + rng.below(if copy { 16 } else { EDIT_DATA });
            let (layer, from) = (rng.below(3), rng.below(3));
            let most = if copy { 14 } else { EDIT_DATA - len + 1 };
            let (dst, src) = (rng.below(20), rng.below(most));
            let first = layers[layer] + dst;
            let last = first + len - 1;
            if last >= 64 || taken[first / 2..=last / 2].contains(&true) {
                continue;
            }
            taken[first / 2..=last / 2].fill(true);
            for i in 0..len {
                let byte = if copy {
                    was[(layers[from] + src + i) % 64]
                } else {
                    edit.data[src + i]
                };
                let to = byte.wrapping_add(if add { was[first + i] } else { 0 });
                want[first + i] = to;
                if layer == 1 {
                    ipv4[first + i] = to;
                }
            }
            let source = if copy {
                Source::Layer(from as u8)
            } else {
                Source::Data
            };
            let [layer, dst, len, src] = [layer, dst, len, src].map(|n| n as u8);
            *write = Write {
                layer,
                dst,
                len,
                source,
                src,
                add,
            };
        }

        let mut b = Bench::new(Sizes::default());
        let [_, _, second, third] = <[Row; 4]>::try_from(vlan_program()).unwrap();
        let first = Row {
            advance: 14,
            next: 2,
            select: [9, 0, 0, 0],
            ..Row::default()
        };
        b.write_rows(vec![
            first,
            Row { layer: 1, ..second },
            Row { layer: 2, ..third },
        ]);
        b.commit([0; 4]);
        b.done(&Command::SetEdit {
            index: 1,
            edit: edit.clone(),
        });
        b.rule(0, b.any(), edited(&[0], 1));
        let out = b.send(1, &f);
        let [
            Output::Forward {
                vports: 1,
                frame: got,
            },
        ] = &out[..]
        else {
            panic!("{out:?}")
        };
        if edit.checksum.is_some() {
            want[24..26].copy_from_slice(&got[24..26]);
            ipv4[24..26].copy_from_slice(&got[24..26]);
            assert_eq!(sum(&ipv4[..64]), sum(&was[..64]), "{edit:?}");
        }
        assert_eq!(*got, want[..f.len()], "{edit:?}");
    }
}

/// A program of p4/'s, and where its key has each field.
struct P4 {
    program: Program,
    key: &'static str,
}

macro_rules! p4 {
    ($name:literal) => {
        P4 {
            program: Program::decode(include_bytes!(concat!("../../../p4/", $name, ".p4b")))
                .expect("a program"),
            key: include_str!(concat!("../../../p4/", $name, ".key")),
        }
    };
}

impl P4 {
    fn fits(&self, sizes: &Sizes) -> bool {
        usize::from(self.program.key_bytes) <= sizes.key_bytes
            && usize::from(self.program.exact_bytes) <= sizes.exact_bytes
    }

    /// Loads it, as the driver does, its own rules after every other.
    fn load(&self, b: &mut Bench) {
        let p = &self.program;
        b.write_rows(p.rows.clone());
        for (index, keyset) in (1..).zip(&p.keysets) {
            let picks: Vec<_> = keyset.0.iter().map(|p| (p.from, p.mask)).collect();
            b.keyset(index, &picks);
        }
        b.commit(p.select);
        for (i, rule) in (1..).zip(p.rules.iter().rev()) {
            assert_eq!(rule.edit, Edit::default());
            let wide = |of: &[u8]| {
                let mut of = of.to_vec();
                of.resize(b.sizes.key_bytes, 0);
                of
            };
            let key = Key {
                key: wide(&rule.key),
                mask: wide(&rule.mask),
            };
            b.rule(b.sizes.rules - i, key, rule.action);
        }
    }

    /// A field's first bit in the key, and its bits.
    fn place(&self, name: &str) -> (usize, usize) {
        let line = self
            .key
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
        let n: Vec<usize> = line
            .expect(name)
            .split(' ')
            .map(|n| n.parse().unwrap())
            .collect();
        (8 * n[0] + n[1], n[2])
    }

    /// `key`, and of a field that is `value`, right-aligned.
    fn with(&self, mut key: Key, name: &str, value: &[u8]) -> Key {
        let (first, bits) = self.place(name);
        for i in 0..bits {
            let (at, from) = (first + bits - 1 - i, 8 * value.len() - 1 - i);
            let one = 0x80 >> (at % 8);
            let set = value[from / 8] & 0x80 >> (from % 8) != 0;
            key = key.bits(at / 8, if set { one } else { 0 }, one);
        }
        key
    }
}

#[test]
fn p4s_vlan_program() {
    let p4 = p4!("vlan");
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        p4.load(&mut b);
        let mut key = b.from(1);
        for (name, value) in [
            ("vlan.isValid()", &[1][..]),
            ("vlan.vid", &[0, 7]),
            ("ipv4.isValid()", &[1]),
            ("ipv4.proto", &[UDP]),
            ("ipv4.dst", &[10, 0, 0, 1]),
            ("ports.isValid()", &[1]),
            ("ports.dst", &[0, 53]),
        ] {
            key = p4.with(key, name, value);
        }
        b.rule(0, key, forward(&[0]));
        let untagged = p4.with(b.any(), "vlan.isValid()", &[0]);
        b.rule(1, p4.with(untagged, "ports.dst", &[0, 53]), forward(&[2]));
        let dns = |options, frag| udp_with([10, 0, 0, 1], 53, options, frag);
        for f in [
            tagged(&dns(0, 0), 7),
            tagged(&dns(2, 0), 7),
            tagged(&dns(1, 0), 0xe007),
        ] {
            assert_eq!(b.send(1, &f), to(&[0], &f));
        }
        assert_eq!(b.send(1, &dns(1, 0)), to(&[2], &dns(1, 0)));
        let other = udp([10, 0, 0, 1], 54);
        for f in [
            tagged(&dns(0, 0), 8),
            tagged(&other, 7),
            other,
            tagged(&dns(0, 5), 7),
        ] {
            assert_eq!(b.send(1, &f), [], "its table's default drops it");
        }
        assert_eq!(b.rule_counts(sizes.rules - 1).0, 4);
    }
}

#[test]
fn p4s_ipv6_program_takes_a_wide_key() {
    let p4 = p4!("ipv6");
    let [small, large] = configurations();
    assert!(!p4.fits(&small) && p4.fits(&large));
    let mut b = Bench::new(large);
    p4.load(&mut b);
    let src: [u8; 16] = std::array::from_fn(|i| 0x20 + i as u8);
    let dst: [u8; 16] = std::array::from_fn(|i| 0x40 + i as u8);
    let key = p4.with(p4.with(b.any(), "ipv6.src", &src), "ipv6.dst", &dst);
    let key = p4.with(p4.with(key, "ipv6.next", &[UDP]), "ports.dst", &[0, 53]);
    b.rule(0, key, forward(&[0]));
    let udp6 = |src: [u8; 16], dst: [u8; 16], port| {
        let ip = [
            &[0x60, 0, 0, 0, 0, 8, UDP, 64],
            &src[..],
            &dst,
            &[0x12, 0x34, 0, port, 0, 8, 0, 0],
        ];
        ethernet(A, 0x86dd, &ip.concat())
    };
    let hit = udp6(src, dst, 53);
    assert_eq!(b.send(1, &hit), to(&[0], &hit));
    let mut last = dst;
    last[15] ^= 1;
    for f in [udp6(dst, src, 53), udp6(src, last, 53), udp6(src, dst, 54)] {
        assert_eq!(b.send(1, &f), []);
    }
}

/// Its access list, then its MAC addresses, table 1, and its groups, chain 2.
#[test]
fn p4s_switch_program() {
    let p4 = p4!("switch");
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        p4.load(&mut b);
        let acl = p4.with(b.any().with(key::CHAIN, &[0]), "ipv4.isValid()", &[1]);
        b.rule(0, p4.with(acl, "ipv4.dst", &[10, 9, 9, 9]), Action::Drop);
        let group = b.any().with(key::CHAIN, &[2]).with(key::STATE, &[3]);
        b.rule(1, group, forward(&[2, 3]));
        for (i, vid, action) in [
            (1, 0, entry_forward(&[0])),
            (1, 7, entry_forward(&[2])),
            (2, 0, EntryAction::Next { state: 3 }),
        ] {
            b.entry(&b.of(1, &[2, 0, 0, 0, 0, i, 0, vid]), action)
                .unwrap();
        }
        let frame = |i, ip| ethernet([2, 0, 0, 0, 0, i], 0x0800, &udp(ip, 53)[14..]);
        let f = frame(1, [10, 0, 0, 1]);
        assert_eq!(b.send(1, &f), to(&[0], &f));
        let f = tagged(&f, 0xa007);
        assert_eq!(b.send(1, &f), to(&[2], &f), "in another VLAN");
        let f = frame(2, [10, 0, 0, 1]);
        assert_eq!(b.send(1, &f), to(&[2, 3], &f), "to a group");
        assert_eq!(b.send(1, &frame(1, [10, 9, 9, 9])), [], "the list drops it");
        let f = frame(3, [10, 0, 0, 1]);
        assert_eq!(b.send(1, &f), slow(1, &f), "a MAC address not there");
    }
}

/// A neighbour, in the exact table, and a route, in the ternary one after it.
#[test]
fn p4s_router_program() {
    let p4 = p4!("router");
    const FAR: [u8; 6] = [2, 0, 0, 0, 0, 0xfa];
    for sizes in configurations() {
        let mut b = Bench::new(sizes);
        p4.load(&mut b);
        b.done(&Command::SetEdit {
            index: 1,
            edit: hop(B),
        });
        b.done(&Command::SetEdit {
            index: 2,
            edit: hop(FAR),
        });
        // Its keyset is the address, and then bit 0 of FLAGS2: bytes 6 to 9 and
        // 19 of the key, as the file's hex dump has it.
        let near = EntryAction::Forward(Forward { vports: 1, edit: 1 });
        b.entry(&b.of(1, &[10, 0, 0, 1, 1]), near).unwrap();
        let valid = p4.with(b.any(), "ipv4.isValid()", &[1]);
        let (at, _) = p4.place("ipv4.dst");
        let route = valid.with(key::CHAIN, &[2]).with(at / 8, &[10, 1]);
        b.rule(1, route, edited(&[2], 2));
        let ttl = p4.with(b.any().with(key::CHAIN, &[0]), "ipv4.ttl", &[1]);
        b.rule(
            0,
            ttl,
            Action::Exact {
                keyset: 0,
                table: 0xffff,
                chain: 0xff,
            },
        );
        for options in [0, 3] {
            let f = summed(udp_with([10, 0, 0, 1], 53, options, 0));
            assert_eq!(b.send(1, &f), to(&[0], &routed(&f, B)), "to a neighbour");
            let f = summed(udp_with([10, 1, 2, 3], 53, options, 0));
            assert_eq!(b.send(1, &f), to(&[2], &routed(&f, FAR)), "by a route");
        }
        let mut last = udp([10, 0, 0, 1], 53);
        last[22] = 1;
        for (f, why) in [
            (summed(last), "a TTL that runs out"),
            (summed(udp([10, 2, 0, 1], 53)), "no route"),
            (ethernet(B, 0x86dd, &[0; 50]), "no IPv4"),
        ] {
            assert_eq!(b.send(1, &f), slow(1, &f), "{why}");
        }
    }
}

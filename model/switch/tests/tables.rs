//! Rules, and the exact table in the chip.

use super::super::exact::set_of;
use super::frames::{A, B, FLOW, Flow, TCP, UDP, ethernet, udp, udp_with};
use super::*;

const ZONE: u16 = 5;

fn each(check: impl Fn(Bench)) {
    configurations().into_iter().map(Bench::new).for_each(check);
}

#[test]
fn a_rule_forwards_and_a_miss_takes_the_slow_path() {
    each(|mut b| {
        b.rule(0, b.from(1).with(key::DST_MAC, &A), forward(&[0]));
        b.rule(1, b.from(0).with(key::DST_MAC, &B), forward(&[3]));
        // From shorter than the key to the longest there is.
        for len in [0, 18, 50, 51, 1500, 2048 - 14] {
            let (hit, miss) = (
                ethernet(A, 0x88b5, &vec![1; len]),
                ethernet(B, 0x88b5, &vec![2; len]),
            );
            assert_eq!(b.send(1, &hit), to(&[0], &hit));
            assert_eq!(b.send(1, &miss), slow(1, &miss));
            assert_eq!(b.send(0, &miss), to(&[3], &miss));
        }
        assert_eq!(
            b.send(1, &ethernet(A, 0x88b5, &[1; 2049 - 14])),
            [],
            "longer than a slot"
        );
        assert_eq!(b.rule_counts(0).0, 6);
    });
}

#[test]
fn a_packet_out_goes_to_its_vport_uncounted() {
    each(|mut b| {
        b.rule(0, b.any(), Action::Drop);
        let f = ethernet(A, 0x88b5, &[9; 300]);
        for vport in 0..4 {
            assert_eq!(
                b.switch.packet_out(vport.into(), f.clone()),
                to(&[vport], &f)
            );
        }
        for vport in [4, 0x100, u32::MAX] {
            assert_eq!(b.switch.packet_out(vport, f.clone()), []);
        }
        assert_eq!(b.switch.packet_out(0, vec![0; 2049]), []);
        assert_eq!(b.rule_counts(0), (0, 0));
    });
}

#[test]
fn a_rule_drops_or_replicates_and_counts_once() {
    each(|mut b| {
        b.rule(
            5,
            b.from(1).with(key::ETHERTYPE, &[0x88, 0xb5]),
            Action::Drop,
        );
        b.rule(6, b.from(1), forward(&[0, 2, 3]));
        let f = ethernet(A, 0x88b5, &[5; 100]);
        for _ in 0..3 {
            assert_eq!(b.send(1, &f), []);
        }
        let g = ethernet(A, 0x88b6, &[5; 200]);
        assert_eq!(b.send(1, &g), to(&[0, 2, 3], &g));
        assert_eq!(b.rule_counts(5), (3, 3 * 114));
        assert_eq!(b.rule_counts(6), (1, 214));
        assert_eq!(b.rule_counts(0), (0, 0), "another rule's");
    });
}

#[test]
fn a_rule_set_again_or_deleted() {
    each(|mut b| {
        let f = ethernet(A, 0x88b5, &[6; 70]);
        b.rule(0, b.from(1), Action::Drop);
        assert_eq!(b.send(1, &f), []);
        b.rule(0, b.from(1), forward(&[0]));
        assert_eq!(b.rule_counts(0), (0, 0));
        assert_eq!(b.send(1, &f), to(&[0], &f));
        b.done(&Command::DeleteRule { index: 0 });
        assert_eq!(b.send(1, &f), slow(1, &f));
    });
}

#[test]
fn the_reset_programs_fields_are_matched() {
    const MORE: u16 = 0x2000;
    each(|mut b| {
        let to_net = b.from(0).flag(key::IPV4).with(key::IP_DST, &[10, 1, 2]);
        b.rule(0, to_net, forward(&[2]));
        b.rule(1, b.from(1).port(53), forward(&[0]));
        b.rule(
            2,
            b.from(1)
                .bits(key::FLAGS, key::FRAG, key::FRAG | key::FIRST_FRAG),
            Action::Drop,
        );
        let request = b.from(1).flag(key::ARP).with(key::IP_PROTO, &[1]);
        b.rule(
            3,
            request.with(key::IP_DST, &[10, 0, 0, 1]),
            forward(&[0, 2]),
        );

        let (inside, outside) = (udp([10, 1, 2, 99], 7), udp([10, 1, 3, 99], 7));
        assert_eq!(b.send(0, &inside), to(&[2], &inside));
        assert_eq!(b.send(0, &outside), slow(0, &outside));
        let dns = |options, frag| udp_with([10, 0, 0, 1], 53, options, frag);
        for (f, want, why) in [
            (dns(0, 0), true, "whole"),
            (dns(0, MORE), true, "a first fragment"),
            (dns(0, 0x4000), true, "not to be fragmented"),
            (dns(1, 0), false, "with options"),
            (ethernet(A, 0x86dd, &[0; 60]), false, "no IPv4"),
        ] {
            let want = if want { to(&[0], &f) } else { slow(1, &f) };
            assert_eq!(b.send(1, &f), want, "{why}");
        }
        for frag in [MORE | 0x10, 0x10] {
            assert_eq!(b.send(1, &dns(0, frag)), [], "a later fragment");
        }
        let arp = |op, kind: [u8; 2], target| {
            let mut p = vec![0, 1, kind[0], kind[1], 6, 4, 0, op];
            p.extend(
                [
                    &A[..],
                    &[10, 0, 0, 2],
                    &[0; 6],
                    &[10, 0, 0, target],
                    &[0; 18],
                ]
                .concat(),
            );
            ethernet([0xff; 6], 0x0806, &p)
        };
        let request = arp(1, [8, 0], 1);
        assert_eq!(b.send(1, &request), to(&[0, 2], &request));
        for f in [
            arp(2, [8, 0], 1),
            arp(1, [8, 0], 3),
            arp(1, [0x86, 0xdd], 1),
        ] {
            assert_eq!(b.send(1, &f), slow(1, &f));
        }
    });
}

/// As Open vSwitch has it: chain 0 takes IPv4 to its connection, and chain 1
/// forwards each direction of an established one to the other side.
fn conntrack(b: &mut Bench) {
    const STATE: u8 = key::CT_TRACKED | key::CT_ESTABLISHED | key::CT_REPLY;
    let track = Action::Connection {
        zone: ZONE,
        chain: 1,
    };
    for vport in [0, 1] {
        let ipv4 = b.from(vport).with(key::CHAIN, &[0]).flag(key::IPV4);
        b.rule(vport.into(), ipv4, track);
    }
    let after = |vport, state| {
        b.from(vport)
            .with(key::CHAIN, &[1])
            .bits(key::STATE, state, STATE)
    };
    let (out, back) = (after(1, STATE & !key::CT_REPLY), after(0, STATE));
    b.rule(2, out, forward(&[0]));
    b.rule(3, back, forward(&[1]));
}

const ESTABLISHED: EntryAction = EntryAction::Next { state: 3 };
const REPLY: EntryAction = EntryAction::Next { state: 7 };

#[test]
fn an_established_connection_is_forwarded_both_ways() {
    each(|mut b| {
        conntrack(&mut b);
        let there = b.entry(&b.of(ZONE, &FLOW.value()), ESTABLISHED).unwrap();
        let back = b
            .entry(&b.of(ZONE, &FLOW.reverse().value()), REPLY)
            .unwrap();
        let (out, reply) = (FLOW.frame(0), FLOW.reverse().frame(0));
        assert_eq!(b.send(1, &out), to(&[0], &out));
        assert_eq!(b.send(0, &reply), to(&[1], &reply));
        let once = (1, out.len() as u64);
        assert_eq!([b.entry_counts(there), b.entry_counts(back)], [once; 2]);
        assert_eq!(
            [0, 1, 2, 3].map(|i| b.rule_counts(i)),
            [once; 4],
            "by both lookups"
        );
    });
}

#[test]
fn a_frame_without_its_connection_takes_the_slow_path() {
    each(|mut b| {
        conntrack(&mut b);
        b.entry(&b.of(6, &FLOW.value()), ESTABLISHED);
        let f = FLOW.frame(0);
        assert_eq!(b.send(1, &f), slow(1, &f), "in another zone");
        let index = b.entry(&b.of(ZONE, &FLOW.value()), ESTABLISHED).unwrap();
        assert_eq!(b.send(1, &f), to(&[0], &f));
        b.done(&Command::DeleteEntry { index });
        assert_eq!(b.send(1, &f), slow(1, &f), "deleted");
        assert_eq!(b.rule_counts(1).0, 3);
        // IPv4 with no ports, as if a connection of zeros were there.
        b.entry(&b.of(ZONE, &[UDP, 10, 0, 0, 2, 10, 0, 0, 1]), ESTABLISHED);
        let f = udp_with([10, 0, 0, 1], 53, 1, 0);
        assert_eq!(b.send(1, &f), slow(1, &f), "without ports");
    });
}

#[test]
fn tcp_segments_conntrack_must_see_take_the_slow_path() {
    each(|mut b| {
        conntrack(&mut b);
        let tcp = Flow {
            protocol: TCP,
            ..FLOW
        };
        let index = b.entry(&b.of(ZONE, &tcp.value()), ESTABLISHED).unwrap();
        let ack = tcp.frame(0x10);
        assert_eq!(b.send(1, &ack), to(&[0], &ack));
        for flags in [0x02, 0x11, 0x04] {
            let f = tcp.frame(flags);
            assert_eq!(b.send(1, &f), slow(1, &f), "flags {flags:#x}");
        }
        assert_eq!(b.entry_counts(index).0, 1);
        // Which is of no matter to a rule without a connection.
        b.rule(0, b.from(1), forward(&[2]));
        let syn = tcp.frame(0x02);
        assert_eq!(b.send(1, &syn), to(&[2], &syn));
    });
}

#[test]
fn there_is_no_third_lookup() {
    each(|mut b| {
        let chain = |b: &Bench, c| b.from(1).with(key::CHAIN, &[c]);
        b.rule(
            0,
            chain(&b, 0),
            Action::Connection {
                zone: ZONE,
                chain: 1,
            },
        );
        b.rule(
            1,
            chain(&b, 1),
            Action::Connection {
                zone: ZONE,
                chain: 2,
            },
        );
        b.entry(&b.of(ZONE, &FLOW.value()), ESTABLISHED);
        let f = FLOW.frame(0);
        assert_eq!(b.send(1, &f), slow(1, &f));
        assert_eq!(b.rule_counts(1).0, 1, "which its rule counts all the same");
    });
}

#[test]
fn a_table_half_full_has_each_entry_found_and_counted() {
    each(|mut b| {
        conntrack(&mut b);
        let flows = (b.sizes.exact_entries / 2).min(4096);
        let mut placed = std::collections::BTreeMap::new();
        for i in 0..flows {
            if let Some(at) = b.entry(&b.of(ZONE, &Flow::number(i).value()), ESTABLISHED) {
                assert_eq!(placed.insert(at, i), None, "a place given twice");
            }
        }
        assert!(
            placed.len() > usize::from(flows) * 92 / 100,
            "{} of {flows}",
            placed.len()
        );
        for (at, i) in placed {
            let f = Flow::number(i).frame(0);
            assert_eq!(b.send(1, &f), to(&[0], &f));
            assert_eq!(b.entry_counts(at), (1, f.len() as u64));
        }
    });
}

#[test]
fn a_full_set_refuses_a_match() {
    each(|mut b| {
        // The chip's sets, of four places in a row.
        let mut sets = std::collections::HashMap::<u16, Vec<u16>>::new();
        let of = |b: &Bench, i| b.of(ZONE, &Flow::number(i).value());
        let mut i = 0;
        while let Some(at) = b.entry(&of(&b, i), ESTABLISHED) {
            sets.entry(at / 4).or_default().push(at);
            i += 1;
        }
        let set = set_of(&of(&b, i), usize::from(b.sizes.exact_entries / 4)) as u16;
        assert_eq!(sets[&set].len(), 4);
        b.done(&Command::DeleteEntry {
            index: sets[&set][2],
        });
        assert_eq!(b.entry(&of(&b, i), ESTABLISHED), Some(sets[&set][2]));
    });
}

#[test]
fn commands_that_cannot_be_carried_out_are_refused() {
    each(|mut b| {
        let (rules, entries) = (b.sizes.rules, b.sizes.exact_entries);
        let key_bytes = 2 * b.sizes.key_bytes;
        let rule = |index: u16, action: [u8; 4]| {
            [
                &[0, 0][..],
                &index.to_le_bytes(),
                &action,
                &vec![0; key_bytes],
            ]
            .concat()
        };
        let exact_bytes = b.sizes.exact_bytes;
        let entry = |action: [u8; 2], edit: u16| {
            [
                &[1, 0][..],
                &edit.to_le_bytes(),
                &action,
                &[1, 0],
                &vec![1; exact_bytes],
            ]
            .concat()
        };
        let cut = |mut command: Vec<u8>| {
            command.pop();
            command
        };
        let [lo, hi] = b.sizes.edits.to_le_bytes();
        for (command, why) in [
            (rule(rules, [1, 0, 0, 0]), "a rule past the table"),
            (rule(0, [0, 0, 1 << 4, 0]), "to a vport past the last"),
            (rule(0, [0, 0, 0, 0]), "to no vport"),
            (rule(0, [0, lo, 1, hi]), "by an edit past the last"),
            (rule(0, [4, 0, 0, 0]), "an entry's action"),
            (rule(0, [5, 0, 0, 0]), "no action"),
            (rule(0, [0x11, 0, 0, 0]), "a keyset without an exact match"),
            (rule(0, [0x43, 0, 0, 0]), "a keyset past the last"),
            (cut(rule(0, [1, 0, 0, 0])), "a rule cut short"),
            (vec![0, 3, 0, 0], "a commit of rules"),
            (vec![6, 1, 0, 0], "no class"),
            (vec![0, 1, 0], "a command cut short"),
            (vec![], "nothing"),
            (
                [&[1, 1][..], &entries.to_le_bytes()].concat(),
                "an entry past the table",
            ),
            (entry([2, 1], 0), "a rule's action"),
            (entry([0, 0], 0), "an entry to no vport"),
            (entry([0, 1 << 4], 0), "an entry to a vport past the last"),
            (entry([0x14, 1], 0), "a keyset of an entry's"),
            (
                entry([0, 1], b.sizes.edits),
                "an entry by an edit past the last",
            ),
            (entry([1, 0], 1), "an entry that drops by an edit"),
            (cut(entry([1, 0], 0)), "an entry cut short"),
        ] {
            assert_eq!(b.raw(&command, 17), [1], "{why}");
        }
        assert_eq!(b.raw(&[0, 2, 0, 0], 16), [1], "no room for the counts");
        assert_eq!(b.raw(&entry([1, 0], 0), 2), [1], "nor for the place");
        assert_eq!(b.raw(&rule(0, [1, 0, 0, 0]), 0), [], "nor for the ack");
        let f = ethernet(A, 0x88b5, &[12; 60]);
        assert_eq!(b.send(1, &f), slow(1, &f), "none was carried out");
        // With more room or bytes than it takes, one is.
        assert_eq!(
            b.raw(&[&rule(0, [1, 0, 0, 0])[..], &[9; 9]].concat(), 17),
            [0]
        );
        assert_eq!(b.send(1, &f), []);
    });
}

#[test]
fn a_reset_empties_the_tables() {
    each(|mut b| {
        conntrack(&mut b);
        b.entry(&b.of(ZONE, &FLOW.value()), ESTABLISHED);
        let f = FLOW.frame(0);
        assert_eq!(b.send(1, &f), to(&[0], &f));
        assert_eq!(b.switch.reset_tables(), []);
        assert_eq!(b.rule_counts(0), (0, 0));
        assert_eq!(b.send(1, &f), slow(1, &f));
        conntrack(&mut b);
        assert_eq!(b.send(1, &f), slow(1, &f));
    });
}

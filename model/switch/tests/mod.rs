//! What software relies on of the switch as a whole: the behaviour that the
//! chip's own tests/flow.rs and tests/flows.rs check, but for its timing.

mod bytes;
mod frames;
mod in_memory;
mod programs;
mod tables;

use super::wire::{
    Action, Command, Counts, Edit, EntryAction, Forward, Match, Program, Reply, Rule, key,
};
use super::{Output, ReadId, Sizes, Switch};

/// The chip's configurations, as ohm.toml has them.
fn configurations() -> [Sizes; 2] {
    let toml = include_str!("../../../ohm.toml");
    let of = |section: &str| {
        let (_, rest) = toml
            .split_once(&format!("\n[{section}]\n"))
            .expect("the section");
        let section = rest.split("\n[").next().unwrap();
        move |name: &str| {
            let value = |line: &str| line.strip_prefix(name)?.strip_prefix(" = ")?.parse().ok();
            section.lines().find_map(value)
        }
    };
    let (small, large) = (of("chip.params"), of("chip.config.400g.params"));
    let sizes = |get: &dyn Fn(&str) -> u16| Sizes {
        vports: 4,
        rules: get("ENTRIES"),
        exact_entries: get("CONNS"),
        key_bytes: get("KEY_BYTES").into(),
        exact_bytes: get("EXACT_BYTES").into(),
        edits: get("EDITS"),
        parse_rows: get("PARSE_ROWS"),
        parse_steps: get("PARSE_STEPS"),
    };
    let small = |name: &str| small(name).expect("a parameter");
    [
        sizes(&small),
        sizes(&|name| large(name).unwrap_or_else(|| small(name))),
    ]
}

#[test]
fn the_default_sizes_are_ohm_tomls() {
    let [small, large] = configurations();
    assert_eq!(small, Sizes::default());
    assert_eq!(
        (large.key_bytes, large.exact_bytes, large.edits),
        (64, 40, 1024)
    );
}

/// Where the table in memory is, if there is one.
const BASE: u64 = 0x12_3456_7000;

/// A switch, and the DPU OS's memory.
struct Bench {
    switch: Switch,
    sizes: Sizes,
    memory: Vec<u8>,
    /// Reads are answered by `answer` alone, and not at once.
    slow: bool,
    reads: Vec<(ReadId, u64, usize)>,
    /// The frames that went somewhere, and the replies, since last taken.
    frames: Vec<Output>,
    replies: Vec<Vec<u8>>,
}

impl Bench {
    fn new(sizes: Sizes) -> Self {
        Self {
            switch: Switch::new(sizes),
            sizes,
            memory: Vec::new(),
            slow: false,
            reads: Vec::new(),
            frames: Vec::new(),
            replies: Vec::new(),
        }
    }

    fn take(&mut self, outputs: Vec<Output>) {
        for output in outputs {
            match output {
                Output::Forward { .. } | Output::PacketIn { .. } => self.frames.push(output),
                Output::Reply(reply) => self.replies.push(reply),
                Output::Read { id, address, bytes } => self.reads.push((id, address, bytes)),
                Output::Write { address, data } => {
                    let at = (address - BASE) as usize;
                    self.memory[at..at + data.len()].copy_from_slice(&data);
                }
            }
        }
        while !self.slow && !self.reads.is_empty() {
            self.answer(0);
        }
    }

    /// Answers the read at `index` of those there are, with what is there now.
    fn answer(&mut self, index: usize) {
        let (id, address, bytes) = self.reads.remove(index);
        let at = (address - BASE) as usize;
        let data = self.memory[at..at + bytes].to_vec();
        let outputs = self.switch.memory_read(id, Some(&data));
        self.take(outputs);
    }

    /// Where a frame from `vport` goes, and any that went with it.
    fn send(&mut self, vport: u8, frame: &[u8]) -> Vec<Output> {
        let outputs = self.switch.frame(vport, frame.to_vec());
        self.take(outputs);
        std::mem::take(&mut self.frames)
    }

    /// The bytes that are written for `command`, given `room` of them.
    fn raw(&mut self, command: &[u8], room: usize) -> Vec<u8> {
        let outputs = self.switch.command(command.to_vec(), room);
        self.take(outputs);
        assert_eq!(self.replies.len(), 1, "a reply to each command");
        self.replies.remove(0)
    }

    fn command(&mut self, command: &Command) -> Reply {
        let reply = self.raw(&command.encode(), command.reply_bytes());
        Reply::decode(&reply).expect("a reply")
    }

    fn done(&mut self, command: &Command) {
        assert_eq!(self.command(command), Reply::Done, "{command:?}");
    }

    fn rule(&mut self, index: u16, key: Key, action: Action) {
        let Key { key, mask } = key;
        self.done(&Command::SetRule {
            index,
            rule: Rule { key, mask, action },
        });
    }

    fn entry(&mut self, matches: &Match, action: EntryAction) -> Option<u16> {
        match self.command(&Command::SetEntry {
            matches: matches.clone(),
            action,
        }) {
            Reply::Place(index) => Some(index),
            Reply::Refused => None,
            reply => panic!("{reply:?}"),
        }
    }

    fn counts(&mut self, command: &Command) -> (u64, u64) {
        match self.command(command) {
            Reply::Counts(Counts { packets, bytes }) => (packets, bytes),
            reply => panic!("{reply:?}"),
        }
    }

    fn rule_counts(&mut self, index: u16) -> (u64, u64) {
        self.counts(&Command::ReadRule { index })
    }

    fn entry_counts(&mut self, index: u16) -> (u64, u64) {
        self.counts(&Command::ReadEntry { index })
    }

    /// A match of `value`, and zeros.
    fn of(&self, table: u16, value: &[u8]) -> Match {
        let mut value = value.to_vec();
        value.resize(self.sizes.exact_bytes, 0);
        Match { table, value }
    }

    /// An empty key and mask.
    fn any(&self) -> Key {
        let zeros = vec![0; self.sizes.key_bytes];
        Key {
            key: zeros.clone(),
            mask: zeros,
        }
    }

    fn from(&self, vport: u8) -> Key {
        self.any().with(key::VPORT, &[vport])
    }
}

/// A rule's key and mask.
#[derive(Clone)]
struct Key {
    key: Vec<u8>,
    mask: Vec<u8>,
}

impl Key {
    /// And of these bytes at `at`.
    fn with(mut self, at: usize, value: &[u8]) -> Self {
        self.key[at..at + value.len()].copy_from_slice(value);
        self.mask[at..at + value.len()].fill(0xff);
        self
    }

    /// And of the bits `mask` of the byte at `at`.
    fn bits(mut self, at: usize, value: u8, mask: u8) -> Self {
        self.key[at] |= value;
        self.mask[at] |= mask;
        self
    }

    fn flag(self, flag: u8) -> Self {
        self.bits(key::FLAGS, flag, flag)
    }

    fn port(self, port: u16) -> Self {
        self.flag(key::L4).with(key::DST_PORT, &port.to_be_bytes())
    }
}

/// To forward to each of `vports`, unedited.
fn forward(vports: &[u8]) -> Action {
    Action::Forward(Forward {
        vports: set(vports),
        edit: 0,
    })
}

fn edited(vports: &[u8], edit: u16) -> Action {
    Action::Forward(Forward {
        vports: set(vports),
        edit,
    })
}

fn entry_forward(vports: &[u8]) -> EntryAction {
    EntryAction::Forward(Forward {
        vports: set(vports),
        edit: 0,
    })
}

fn set(vports: &[u8]) -> u8 {
    vports.iter().fold(0, |set, v| set | 1 << v)
}

/// That `frame` went out of each of `vports`, and nothing else did.
fn to(vports: &[u8], frame: &[u8]) -> Vec<Output> {
    vec![Output::Forward {
        vports: set(vports),
        frame: frame.to_vec(),
    }]
}

/// Or to the CPU port, from `vport`.
fn slow(vport: u8, frame: &[u8]) -> Vec<Output> {
    vec![Output::PacketIn {
        vport,
        frame: frame.to_vec(),
    }]
}

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }
}

//! The switch: where each frame goes, and what each command does.
//!
//! A frame's key is looked up in the ternary table. Its rule forwards or drops
//! it, or has it looked up in the exact table, whose entry forwards or drops
//! it, or has it looked up in the ternary table once more, in a chain and with
//! a state. One that nothing forwards or drops takes the slow path, to the
//! CPU port: a packet-in.
//!
//! With the exact table in memory, a frame waits while its entry's set is
//! read. Others go ahead of it, but for those of the same set, so that each
//! flow keeps its order. A command waits until no frame does, and what comes
//! after it waits behind it. So every frame is wholly before or after each
//! command, and after one, nothing read from memory before it is used.

use std::collections::{BTreeMap, VecDeque};

use super::Sizes;
use super::exact::Exact;
use super::memory::{Memory, Set};
use super::parser::{Layers, Parser};
use super::rules::Rules;
use super::wire::{
    Action, Command, Counts, Edit, EntryAction, Forward, Match, Reply, SET_BYTES, key,
};

/// The most bytes of a frame: a longer one is dropped.
pub const MAX_FRAME: usize = 2048;

/// The keyset of a connection's match.
const CONNECTION_KEYSET: u8 = 0;

/// Names a read of memory, never the same twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadId(u64);

/// What is to be done, in the order given: a read is to have what was written
/// before it, and a reply is to be seen only once what was written before it
/// can be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send the frame out of each vport v of bit v in `vports`.
    Forward { vports: u8, frame: Vec<u8> },
    /// Send the frame, which came in on `vport`, to the CPU port.
    PacketIn { vport: u8, frame: Vec<u8> },
    /// The next command is done, in the order that they came. These are the
    /// bytes to write for it: none, if it had no room for any.
    Reply(Vec<u8>),
    /// Read memory, and give what is there to [`Switch::memory_read`]. Reads
    /// may be answered in any order.
    Read {
        id: ReadId,
        address: u64,
        bytes: usize,
    },
    /// Write memory. There is nothing to answer.
    Write { address: u64, data: Vec<u8> },
}

enum Input {
    Frame { vport: u8, frame: Vec<u8> },
    PacketOut { vport: u32, frame: Vec<u8> },
    Command { command: Vec<u8>, room: usize },
}

/// A frame whose rule has it looked up in the exact table.
struct Lookup {
    vport: u8,
    frame: Vec<u8>,
    key: Vec<u8>,
    layers: Layers,
    matches: Match,
    /// The chain that it may go on to.
    chain: u8,
    /// Whether it goes on even if it has no entry.
    without_entry: bool,
}

/// A set that is being read, and the frames that wait for it, in order.
struct Waiting {
    set: u64,
    lookups: Vec<Lookup>,
}

/// The switch. Each of its inputs returns what is to be done of it, and of any
/// before it that waited.
pub struct Switch {
    sizes: Sizes,
    parser: Parser,
    rules: Rules,
    exact: Exact,
    /// By number. Number 0 is none, and is never set.
    edits: Vec<Option<Edit>>,
    /// Where the exact table is, if not in the chip.
    memory: Option<Memory>,
    waiting: BTreeMap<ReadId, Waiting>,
    /// A command that waits for those, and all that came after it.
    held: VecDeque<Input>,
    next_read: u64,
}

impl Switch {
    /// A switch out of reset. Panics on sizes that no chip can have.
    pub fn new(sizes: Sizes) -> Self {
        sizes.check();
        Self {
            sizes,
            parser: Parser::new(&sizes),
            rules: Rules::new(sizes.rules),
            exact: Exact::new(sizes.exact_entries),
            edits: vec![None; usize::from(sizes.edits)],
            memory: None,
            waiting: BTreeMap::new(),
            held: VecDeque::new(),
            next_read: 0,
        }
    }

    pub const fn sizes(&self) -> &Sizes {
        &self.sizes
    }

    /// Whether the exact table is in memory, which it is from its command
    /// until a reset. Reads and writes already given out are the caller's.
    pub const fn uses_memory(&self) -> bool {
        self.memory.is_some()
    }

    /// A frame that came in on `vport`, the uplink, 0, or a host's function.
    pub fn frame(&mut self, vport: u8, frame: Vec<u8>) -> Vec<Output> {
        debug_assert!(vport < self.sizes.vports);
        self.input(Input::Frame { vport, frame })
    }

    /// A frame from the CPU port, for the vport that its tag names. If there is
    /// none, it is dropped.
    pub fn packet_out(&mut self, vport: u32, frame: Vec<u8>) -> Vec<Output> {
        self.input(Input::PacketOut { vport, frame })
    }

    /// A command, as [`Command`] lays it out, with `room` bytes for its reply.
    pub fn command(&mut self, command: Vec<u8>, room: usize) -> Vec<Output> {
        self.input(Input::Command { command, room })
    }

    /// What was read of memory, or None if it could not be: the frames that
    /// waited for it then take the slow path. A read from before a reset is
    /// ignored.
    pub fn memory_read(&mut self, id: ReadId, data: Option<&[u8]>) -> Vec<Output> {
        let mut out = Vec::new();
        let Some(Waiting { set, lookups }) = self.waiting.remove(&id) else {
            return out;
        };
        let mut set = data.and_then(|data| Set::decode(set, data, self.sizes.exact_bytes));
        for lookup in lookups {
            if let Some(set) = &mut set {
                let action = set.take(&lookup.matches, lookup.frame.len());
                self.after_exact(lookup, action, &mut out);
            } else {
                out.push(lookup.slow_path());
            }
        }
        let writes = set.iter().flat_map(Set::writes);
        out.extend(writes.map(|(address, data)| Output::Write {
            address,
            data: data.to_vec(),
        }));
        self.advance(&mut out);
        out
    }

    /// A reset of the eSwitch manager's function: the tables, the parser and
    /// the edits are as a new switch's. Commands that waited are dropped,
    /// without a reply, and frames that did go on, by the empty tables.
    pub fn reset_tables(&mut self) -> Vec<Output> {
        let waiting = std::mem::take(&mut self.waiting);
        let held = std::mem::take(&mut self.held);
        self.reset();
        let lookups = waiting.into_values().flat_map(|w| w.lookups);
        self.held = lookups
            .map(|l| Input::Frame {
                vport: l.vport,
                frame: l.frame,
            })
            .collect();
        self.held.extend(
            held.into_iter()
                .filter(|i| !matches!(i, Input::Command { .. })),
        );
        let mut out = Vec::new();
        self.advance(&mut out);
        out
    }

    /// A reset of the DPU's link: that, and every frame here is lost.
    pub fn reset(&mut self) {
        *self = Self {
            next_read: self.next_read,
            ..Self::new(self.sizes)
        };
    }

    fn input(&mut self, input: Input) -> Vec<Output> {
        let mut out = Vec::new();
        self.held.push_back(input);
        self.advance(&mut out);
        out
    }

    /// Takes what is held, as far as a command that is to wait.
    fn advance(&mut self, out: &mut Vec<Output>) {
        while let Some(input) = self.held.pop_front() {
            match input {
                Input::Command { .. } if !self.waiting.is_empty() => {
                    self.held.push_front(input);
                    return;
                }
                Input::Command { command, room } => {
                    let reply = self.carry_out(&command, room);
                    out.push(Output::Reply(reply.map_or_else(Vec::new, Reply::encode)));
                }
                Input::Frame { frame, .. } | Input::PacketOut { frame, .. }
                    if frame.len() > MAX_FRAME => {}
                Input::PacketOut { vport, frame } => {
                    if vport < self.sizes.vports.into() {
                        out.push(Output::Forward {
                            vports: 1 << vport,
                            frame,
                        });
                    }
                }
                Input::Frame { vport, frame } => self.classify(vport, frame, out),
            }
        }
    }

    /// The first lookup, in chain 0.
    fn classify(&mut self, vport: u8, frame: Vec<u8>, out: &mut Vec<Output>) {
        let parsed = self.parser.parse(vport, &frame);
        let action = self.rules.take(&parsed.key, frame.len());
        // A frame without ports has no connection, and conntrack is to see
        // one that opens or closes its own.
        let may_be_tracked = !parsed.slow && parsed.key[key::FLAGS] & key::L4 != 0;
        let (keyset, table, chain, without_entry) = match action {
            Some(Action::Forward(forward)) => {
                return self.forward(forward, frame, &parsed.layers, out);
            }
            Some(Action::Drop) => return,
            Some(Action::Connection { zone, chain }) if may_be_tracked => {
                (CONNECTION_KEYSET, zone, chain, false)
            }
            Some(Action::Exact {
                keyset,
                table,
                chain,
            }) => (keyset, table, chain, true),
            Some(Action::Connection { .. }) | None => {
                return out.push(Output::PacketIn { vport, frame });
            }
        };
        let matches = Match {
            table,
            value: self.parser.value(keyset, &parsed.key),
        };
        let lookup = Lookup {
            vport,
            frame,
            key: parsed.key,
            layers: parsed.layers,
            matches,
            chain,
            without_entry,
        };
        if let Some(memory) = self.memory {
            self.wait(memory.set_of(&lookup.matches), lookup, out);
        } else {
            let action = self.exact.take(&lookup.matches, lookup.frame.len());
            self.after_exact(lookup, action, out);
        }
    }

    /// Has a frame wait for the set at address `set`.
    fn wait(&mut self, set: u64, lookup: Lookup, out: &mut Vec<Output>) {
        if let Some(waiting) = self.waiting.values_mut().find(|w| w.set == set) {
            waiting.lookups.push(lookup);
            return;
        }
        let id = ReadId(self.next_read);
        self.next_read += 1;
        self.waiting.insert(
            id,
            Waiting {
                set,
                lookups: vec![lookup],
            },
        );
        out.push(Output::Read {
            id,
            address: set,
            bytes: SET_BYTES,
        });
    }

    /// What its entry says, if it has one, and then the second lookup.
    fn after_exact(
        &mut self,
        mut lookup: Lookup,
        action: Option<EntryAction>,
        out: &mut Vec<Output>,
    ) {
        let state = match action {
            Some(EntryAction::Forward(forward)) => {
                return self.forward(forward, lookup.frame, &lookup.layers, out);
            }
            Some(EntryAction::Drop) => return,
            Some(EntryAction::Next { state }) => state,
            None if lookup.without_entry => 0,
            None => return out.push(lookup.slow_path()),
        };
        lookup.key[key::CHAIN] = lookup.chain;
        lookup.key[key::STATE] = state;
        match self.rules.take(&lookup.key, lookup.frame.len()) {
            Some(Action::Forward(forward)) => {
                self.forward(forward, lookup.frame, &lookup.layers, out);
            }
            Some(Action::Drop) => {}
            // There is no third lookup.
            Some(Action::Connection { .. } | Action::Exact { .. }) | None => {
                out.push(lookup.slow_path());
            }
        }
    }

    fn forward(&self, by: Forward, mut frame: Vec<u8>, layers: &Layers, out: &mut Vec<Output>) {
        // Those of an entry in memory are as software wrote them, unchecked.
        let vports = by.vports & (u8::MAX >> (8 - self.sizes.vports));
        let edit = self.edits.get(usize::from(by.edit % self.sizes.edits));
        if let Some(Some(edit)) = edit {
            edit.apply(&mut frame, layers);
        }
        if vports != 0 {
            out.push(Output::Forward { vports, frame });
        }
    }

    /// The reply to a command, or None if it has no room for one, in which case
    /// nothing is done.
    fn carry_out(&mut self, command: &[u8], room: usize) -> Option<Reply> {
        if room == 0 {
            return None;
        }
        let command = Command::decode(command, &self.sizes);
        let command = command.filter(|c| c.reply_bytes() <= room);
        Some(
            command
                .and_then(|c| self.execute(c))
                .unwrap_or(Reply::Refused),
        )
    }

    /// None if it cannot be done as things are.
    fn execute(&mut self, command: Command) -> Option<Reply> {
        match command {
            Command::SetRule { index, rule } => self.rules.set(index, rule),
            Command::DeleteRule { index } => self.rules.delete(index),
            Command::ReadRule { index } => return Some(Reply::Counts(self.rules.counts(index))),

            // The chip's own entries are of no use once the table is in memory.
            Command::SetEntry { .. } | Command::DeleteEntry { .. } | Command::ReadEntry { .. }
                if self.uses_memory() =>
            {
                return None;
            }
            Command::SetEntry { matches, action } => {
                return self.exact.set(matches, action).map(Reply::Place);
            }
            Command::DeleteEntry { index } => self.exact.delete(index),
            Command::ReadEntry { index } => return Some(Reply::Counts(self.exact.counts(index))),

            Command::SetRow { index, row } => self.parser.set_row(index, Some(row)),
            Command::DeleteRow { index } => self.parser.set_row(index, None),
            Command::SetKeyset { index, keyset } => self.parser.set_keyset(index, Some(keyset)),
            Command::DeleteKeyset { index } => self.parser.set_keyset(index, None),
            Command::Commit { select } => self.parser.commit(select),

            Command::SetEdit { index, edit } => self.edits[usize::from(index)] = Some(edit),
            Command::DeleteEdit { index } => self.edits[usize::from(index)] = None,

            Command::UseMemory { sets_log2, base } => {
                if self.uses_memory() || self.exact.was_used() {
                    return None;
                }
                self.memory = Some(Memory::new(base, sets_log2));
            }
            Command::Release { .. } | Command::ReadMatch { .. } if !self.uses_memory() => {
                return None;
            }
            // Nothing is kept of an entry once the frames before this are
            // done, as they are, and their counts are written.
            Command::Release { .. } => {}
            Command::ReadMatch { .. } => return Some(Reply::Counts(Counts::IN_MEMORY)),
        }
        Some(Reply::Done)
    }
}

impl Lookup {
    fn slow_path(self) -> Output {
        Output::PacketIn {
            vport: self.vport,
            frame: self.frame,
        }
    }
}

//! A link's functions, the PF and its VFs, each with its registers
//! (`virtio`), a virtio-net queue pair and, on the eSwitch manager's, a
//! controlq after it. Between their virtqueues and the switch are whole
//! frames and commands.
//!
//! A transmit chain is a frame behind a `virtio_net_hdr`. One for a function
//! waits for a receive chain, and goes in it behind a header with only
//! `num_buffers` set; it is dropped if `QDEPTH` wait already. One too long for
//! its chain is dropped, and the chain used empty. Frames shorter than an
//! Ethernet header or longer than `FRAME_MAX` are dropped either way. The
//! eSwitch manager's have a tag, a DW, ahead of them both ways, which these
//! lengths leave out.
//!
//! A queue does a chain at a time and the queues take no turns, as what they
//! share has no limit here. A function without Bus Master Enable begins no
//! read: what it was notified of waits.

use super::dma::{Dma, Span, cut};
use super::queue::{Queue, Regs, total};
use super::switch::ReadId;
use super::virtio::{FEATURES, NO_VECTOR, Registers};
use crate::params;
use ohm_sim::Identity;
use ohm_sim::axi::Op;
use ohm_sim::bridge::Bus;
use std::collections::VecDeque;

const RXQ: u16 = 0;
const TXQ: u16 = 1;
const CTRLQ: u16 = 2;

/// `struct virtio_net_hdr_mrg_rxbuf`, as a received frame has it.
const HEADER: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
const ETH_HLEN: usize = 14;
const FRAME_MAX: usize = 1514;
/// The longest command: a rule, its key and its mask.
const COMMAND_MAX: usize = 8 + 2 * params::KEY_BYTES as usize;
/// The frames that wait for a function's receive chains, beyond which one for
/// it is dropped.
const WAITING: usize = params::QDEPTH as usize;

const AVAIL_F_NO_INTERRUPT: u8 = 1;

/// What a link has for the switch.
#[derive(Debug)]
pub enum Event {
    /// A frame function `func` sent, and the tag that was ahead of it, or 0.
    Frame { func: u8, tag: u32, frame: Vec<u8> },
    /// A command, and the room for its reply.
    Command { command: Vec<u8>, room: usize },
    /// `Link::read`'s bytes, or none if they could not be read.
    Read { id: ReadId, data: Option<Vec<u8>> },
    /// A function is reset, by its driver or by PCI Express.
    Reset,
}

/// What a DMA is for: a function's queue, or the switch.
#[derive(Clone, Copy, Debug)]
enum Tag {
    Queue { func: u8, queue: u16, what: What },
    SwitchRead(ReadId),
    SwitchWrite,
}

#[derive(Clone, Copy, Debug)]
enum What {
    /// The next of its rings or descriptors.
    Ring,
    /// Its chain's readable bytes.
    Data,
    /// The available ring's flags, once a chain is used.
    Flags,
    Write,
}

impl Tag {
    const fn of(&self, f: u8) -> bool {
        matches!(self, Self::Queue { func, .. } if *func == f)
    }
}

#[derive(Debug)]
struct Function {
    registers: Registers,
    /// It is enabled, and not in a Function Level Reset.
    active: bool,
    /// Its queues run: from when it is live, and nothing from before is under
    /// way, until it is not.
    up: bool,
    queues: Vec<Queue>,
    /// The frames that wait for its receive chains, each behind its tag.
    waiting: VecDeque<Vec<u8>>,
}

impl Function {
    fn new(registers: Registers) -> Self {
        Self {
            registers,
            active: false,
            up: false,
            queues: Vec::new(),
            waiting: VecDeque::new(),
        }
    }
}

#[derive(Debug)]
pub struct Link {
    pf: &'static Identity,
    functions: Vec<Function>,
    dma: Dma<Tag>,
    /// The bytes of the tag ahead of each frame, and each function's queues.
    tag: usize,
    queues: usize,
}

impl Link {
    /// The host's: virtio-net functions.
    pub fn host(pf: &'static Identity) -> Self {
        Self::new(pf, 0, 2)
    }

    /// The eSwitch manager's.
    pub fn manager(pf: &'static Identity) -> Self {
        Self::new(pf, 4, 3)
    }

    fn new(pf: &'static Identity, tag: usize, queues: usize) -> Self {
        let function = |f: u32| {
            let sr_iov = f == 0 && pf.total_vfs > 0;
            let features = FEATURES | if sr_iov { super::virtio::F_SR_IOV } else { 0 };
            Function::new(Registers::new(pf, features, queues))
        };
        Self {
            pf,
            functions: (0..=pf.total_vfs).map(function).collect(),
            dma: Dma::default(),
            tag,
            queues,
        }
    }

    /// Takes what came on `bus`. `more` has the registers past the transport's.
    pub fn take(&mut self, bus: &mut Bus, more: &dyn Fn(u64) -> u32) -> Vec<Event> {
        if bus.in_reset() {
            *self = Self::new(self.pf, self.tag, self.queues);
            return Vec::new();
        }
        let mut events = Vec::new();
        for f in 0..self.functions.len() as u8 {
            let active = bus.fn_active() >> f & 1 != 0;
            let was = std::mem::replace(&mut self.functions[usize::from(f)].active, active);
            if was && !active {
                self.dma.forget(|tag| tag.of(f));
                let fresh = Self::new(self.pf, self.tag, self.queues);
                self.functions[usize::from(f)] = fresh.functions.into_iter().nth(f.into()).unwrap();
                events.push(Event::Reset);
            }
        }
        while let Some((tag, data)) = self.dma.done(bus) {
            self.done(bus, tag, data, &mut events);
        }
        if let Some(access) = bus.config() {
            let mut read = 0;
            if let Some(function) = self.functions.get_mut(usize::from(access.func)) {
                let queues = &mut function.queues;
                read = function.registers.config(&access, &mut |r, offset, op| {
                    bar0(r, queues, offset, op, more)
                });
                self.settle(access.func, &mut events);
            }
            if access.write.is_none() {
                bus.config_read_data(read);
            }
        }
        while let Some(access) = bus.access() {
            let mut read = 0;
            if let Some(f) = self.functions.get_mut(usize::from(access.func)) {
                let (registers, queues) = (&mut f.registers, &mut f.queues);
                read = bar0(registers, queues, access.offset, &access.op, more);
                self.settle(access.func, &mut events);
            }
            bus.respond(Ok(vec![read]));
        }
        events
    }

    /// Takes function `func` down as its status has it, and resets it once it
    /// has nothing under way.
    fn settle(&mut self, func: u8, events: &mut Vec<Event>) {
        let f = &mut self.functions[usize::from(func)];
        f.up &= f.registers.live();
        if f.registers.resetting && !self.dma.any(|tag| tag.of(func)) {
            f.registers.reset();
            events.push(Event::Reset);
        }
    }

    /// Puts `frame` behind `tag` to function `func`, if there is one.
    pub fn deliver(&mut self, func: u8, tag: u32, frame: &[u8]) {
        let tag = &tag.to_le_bytes()[..self.tag];
        if let Some(f) = self.functions.get_mut(usize::from(func))
            && f.active
            && (ETH_HLEN..=FRAME_MAX).contains(&frame.len())
            && f.waiting.len() < WAITING
        {
            f.waiting.push_back([tag, frame].concat());
        }
    }

    /// Drops the frames that wait, as the switch's reset does.
    pub fn drop_waiting(&mut self) {
        self.functions.iter_mut().for_each(|f| f.waiting.clear());
    }

    /// Reads `len` bytes from `addr` for the switch, as function 0. What is read
    /// has every write before it.
    pub fn read(&mut self, bus: &mut Bus, id: ReadId, addr: u64, len: usize) {
        let span = Span { addr, len };
        self.dma.read(bus, 0, Tag::SwitchRead(id), &[span]);
    }

    /// Writes `data` at `addr` for the switch.
    pub fn write(&mut self, bus: &mut Bus, addr: u64, data: Vec<u8>) {
        let span = Span {
            addr,
            len: data.len(),
        };
        self.dma.write(bus, 0, Tag::SwitchWrite, &[span], data);
    }

    /// Whether a read or write for the switch is under way.
    pub fn switch_busy(&self) -> bool {
        self.dma
            .any(|tag| matches!(tag, Tag::SwitchRead(_) | Tag::SwitchWrite))
    }

    /// Writes the reply to function 0's command, after every write before it.
    pub fn reply(&mut self, bus: &mut Bus, reply: Vec<u8>) {
        self.finish(bus, 0, CTRLQ, reply);
    }

    /// Goes on with every queue that can, and returns what that has for the
    /// switch.
    pub fn advance(&mut self, bus: &mut Bus) -> Vec<Event> {
        let mut events = Vec::new();
        for func in 0..self.functions.len() as u8 {
            self.settle(func, &mut events);
            let f = &mut self.functions[usize::from(func)];
            if !f.up && f.registers.live() && !self.dma.any(|tag| tag.of(func)) {
                f.up = true;
                f.queues = (0..self.queues).map(|_| Queue::default()).collect();
            }
            if f.up && bus.bus_master() >> func & 1 != 0 {
                for queue in 0..self.queues as u16 {
                    while self.step(bus, func, queue, &mut events) {}
                }
            }
        }
        events
    }

    /// A step of a queue, if it has one to take: whether another may follow.
    fn step(&mut self, bus: &mut Bus, func: u8, queue: u16, events: &mut Vec<Event>) -> bool {
        let f = &mut self.functions[usize::from(func)];
        let (q, regs) = (
            &mut f.queues[usize::from(queue)],
            f.registers.queues[usize::from(queue)],
        );
        if !regs.enable || queue == RXQ && f.waiting.is_empty() {
            return false;
        }
        let tag = |what| Tag::Queue { func, queue, what };
        if let Some(span) = q.look(&regs) {
            self.dma.read(bus, func, tag(What::Ring), &[span]);
            return false;
        }
        let Some(chain) = q.take() else {
            return false;
        };
        let (readable, writable) = (total(&chain.readable), total(&chain.writable));
        let head = HEADER.len() + self.tag;
        match queue {
            RXQ => {
                let data = [&HEADER[..], &f.waiting.pop_front().unwrap()].concat();
                let fits = data.len() <= writable;
                self.finish(bus, func, queue, if fits { data } else { Vec::new() });
                return true;
            }
            TXQ if (head + ETH_HLEN..=head + FRAME_MAX).contains(&readable) => {
                let spans = cut(&chain.readable, HEADER.len(), readable);
                self.dma.read(bus, func, tag(What::Data), &spans);
            }
            CTRLQ if writable > 0 && readable > 0 => {
                let spans = cut(&chain.readable, 0, COMMAND_MAX);
                self.dma.read(bus, func, tag(What::Data), &spans);
            }
            CTRLQ if writable > 0 => {
                let (command, room) = (Vec::new(), writable);
                events.push(Event::Command { command, room });
            }
            _ => {
                self.finish(bus, func, queue, Vec::new());
                return true;
            }
        }
        false
    }

    /// Writes `data` to the chain a queue has, if it has one, and uses it.
    fn finish(&mut self, bus: &mut Bus, func: u8, queue: u16, mut data: Vec<u8>) {
        let f = &mut self.functions[usize::from(func)];
        let Some(q) = f.queues.get_mut(usize::from(queue)) else {
            return;
        };
        let regs = f.registers.queues[usize::from(queue)];
        let (true, Some(chain)) = (f.up, q.taken()) else {
            return;
        };
        data.truncate(total(&chain.writable));
        let tag = |what| Tag::Queue { func, queue, what };
        let len = data.len();
        if len > 0 {
            let spans = cut(&chain.writable, 0, len);
            self.dma.write(bus, func, tag(What::Write), &spans, data);
        }
        for (span, data) in q.used(&regs, len) {
            self.dma.write(bus, func, tag(What::Write), &[span], data);
        }
        self.dma.read(bus, func, tag(What::Flags), &[regs.flags()]);
    }

    /// Takes the DMA for `tag`, which is done.
    fn done(&mut self, bus: &mut Bus, tag: Tag, data: Option<Vec<u8>>, events: &mut Vec<Event>) {
        let (func, queue, what) = match tag {
            Tag::SwitchRead(id) => return events.push(Event::Read { id, data }),
            Tag::SwitchWrite => return,
            Tag::Queue { func, queue, what } => (func, queue, what),
        };
        let f = &mut self.functions[usize::from(func)];
        if !f.up {
            return;
        }
        let regs: Regs = f.registers.queues[usize::from(queue)];
        let q = &mut f.queues[usize::from(queue)];
        let broken = match what {
            What::Write => false,
            What::Ring => match q.came(&regs, data.as_deref()) {
                Ok(Some(span)) => {
                    self.dma.read(bus, func, tag, &[span]);
                    false
                }
                Ok(None) => false,
                Err(_) => true,
            },
            What::Flags => match data {
                Some(flags) if flags[0] & AVAIL_F_NO_INTERRUPT == 0 => {
                    f.registers.isr |= crate::regs::ISR_QUEUE_MASK;
                    if regs.vector != NO_VECTOR {
                        bus.interrupt(func, regs.vector as u8);
                    }
                    false
                }
                flags => flags.is_none(),
            },
            What::Data => {
                let room = q.taken().map_or(0, |chain| total(&chain.writable));
                match data {
                    Some(command) if queue == CTRLQ => {
                        events.push(Event::Command { command, room });
                    }
                    Some(mut frame) => {
                        let tag = frame.drain(..self.tag).rev();
                        let tag = tag.fold(0, |tag, b| tag << 8 | u32::from(b));
                        events.push(Event::Frame { func, tag, frame });
                        self.finish(bus, func, queue, Vec::new());
                    }
                    None => self.finish(bus, func, queue, Vec::new()),
                }
                false
            }
        };
        if broken {
            let f = &mut self.functions[usize::from(func)];
            f.up = false;
            if let Some(vector) = f.registers.needs_reset() {
                bus.interrupt(func, vector as u8);
            }
        }
    }
}

/// An access to a function's BAR0, and what it reads.
fn bar0(
    registers: &mut Registers,
    queues: &mut [Queue],
    offset: u64,
    op: &Op,
    more: &dyn Fn(u64) -> u32,
) -> u32 {
    let (read, notified) = registers.access(offset, op, more);
    if let Some(queue) = notified.and_then(|q| queues.get_mut(usize::from(q))) {
        queue.kicked = true;
    }
    read
}

//! dpu0 as a model, loosely timed: what the chip does, in whole frames, and
//! roughly when.
//!
//! This is its shell: PCI Express, virtio and Ethernet about the switch's
//! core, which is `switch`. The host's link has the virtio-net
//! functions, vports 1 and up, and `ecpf` the eSwitch manager, whose queue
//! pair is the CPU port (`link`); the uplink is vport 0. What each link keeps
//! resets with it, and the switch with `ecpf`, which loses every frame in it:
//! while that is in reset, frames are dropped.
//!
//! Registers and commands are answered at once, and a frame leaves the switch
//! `SWITCH` after it is in, or after what it waited for. DMA and the wire take
//! the time ohm's simulator gives them. A vport's queue holds `QDEPTH` frames,
//! and drops those past them. Nothing else is counted: nothing waits for its
//! turn, so how fast frames go here says nothing of a chip's bandwidth.

mod dma;
mod link;
mod queue;
mod switch;
mod virtio;

use crate::{ecpf, params};
use link::{Event, Link};
use ohm_sim::Links;
use ohm_sim::bridge::Bus;
use ohm_sim::model::{Events, Model, Time};
use std::collections::VecDeque;
use switch::wire::{KEYSETS, MAX_SETS_LOG2, WAYS};
use switch::{Output, Sizes, Switch};

/// A frame's time through the switch: the RTL's classifier and editor, at
/// `dpu0_pkg::CLASS_STAGES`, 42, and its buffers, at some 20 cycles of 4 ns.
const SWITCH: Time = Time::ns(250);

/// The uplink, then the host's functions.
const VPORTS: u8 = 2 + crate::IDENTITY.total_vfs as u8;

const SIZES: Sizes = Sizes {
    vports: VPORTS,
    rules: params::ENTRIES as u16,
    exact_entries: params::CONNS as u16,
    key_bytes: params::KEY_BYTES as usize,
    exact_bytes: params::EXACT_BYTES as usize,
    edits: params::EDITS as u16,
    parse_rows: params::PARSE_ROWS as u16,
    parse_steps: params::PARSE_STEPS as u16,
};

#[derive(Debug)]
pub struct Dpu0 {
    host: Link,
    ecpf: Link,
    switch: Switch,
    /// The frames on their way out of the switch.
    leaving: Events<Output>,
    /// Those the uplink brought, and those to go out on it.
    arrived: VecDeque<Vec<u8>>,
    sent: VecDeque<Vec<u8>>,
}

impl Model for Dpu0 {
    const LINKS: Links = crate::LINKS;
    const ETH: bool = true;

    fn new(_plusargs: &[&str]) -> Self {
        Self {
            host: Link::host(&crate::LINKS[0][0]),
            ecpf: Link::manager(&crate::LINKS[1][0]),
            switch: Switch::new(SIZES),
            leaving: Events::default(),
            arrived: VecDeque::new(),
            sent: VecDeque::new(),
        }
    }

    fn receive(&mut self, _now: Time, frame: Vec<u8>) {
        self.arrived.push_back(frame);
    }

    fn transmit(&mut self) -> Option<Vec<u8>> {
        self.sent.pop_front()
    }

    fn run(&mut self, now: Time, links: &mut [Bus]) -> Option<Time> {
        let [host, ecpf] = links else {
            panic!("dpu0 has two links, not {}", links.len());
        };
        // The DPU's driver waits for this to clear before it frees the memory.
        let active = self.switch.uses_memory() || self.ecpf.switch_busy();
        let from_host = self.host.take(host, &|_| 0);
        let from_ecpf = self.ecpf.take(ecpf, &|offset| register(offset, active));
        let arrived = std::mem::take(&mut self.arrived);
        if ecpf.in_reset() {
            self.switch.reset();
            self.leaving = Events::default();
            self.host.drop_waiting();
        } else {
            for frame in arrived {
                let outputs = self.switch.frame(0, frame);
                self.carry_out(now, ecpf, outputs);
            }
            for event in from_host {
                if let Event::Frame { func, frame, .. } = event {
                    let outputs = self.switch.frame(1 + func, frame);
                    self.carry_out(now, ecpf, outputs);
                }
            }
            self.manage(now, ecpf, from_ecpf);
        }
        while let Some(output) = self.leaving.take(now) {
            self.leave(output);
        }
        // The host's has nothing for the switch before a read of it is done.
        self.host.advance(host);
        let events = self.ecpf.advance(ecpf);
        self.manage(now, ecpf, events);
        self.leaving.next()
    }
}

impl Dpu0 {
    /// Gives the switch what the eSwitch manager's link has for it.
    fn manage(&mut self, now: Time, ecpf: &mut Bus, events: Vec<Event>) {
        for event in events {
            let outputs = match event {
                Event::Frame { tag, frame, .. } => {
                    // The tag's low half is the vport.
                    self.switch.packet_out(tag & 0xffff, frame)
                }
                Event::Command { command, room } => self.switch.command(command, room),
                Event::Read { id, data } => self.switch.memory_read(id, data.as_deref()),
                Event::Reset => self.switch.reset_tables(),
            };
            self.carry_out(now, ecpf, outputs);
        }
    }

    /// Does what the switch asks for, in order.
    fn carry_out(&mut self, now: Time, ecpf: &mut Bus, outputs: Vec<Output>) {
        for output in outputs {
            match output {
                Output::Forward { .. } | Output::PacketIn { .. } => {
                    self.leaving.at(now + SWITCH, output);
                }
                Output::Reply(reply) => self.ecpf.reply(ecpf, reply),
                Output::Read { id, address, bytes } => {
                    self.ecpf.read(ecpf, id, address, bytes);
                }
                Output::Write { address, data } => self.ecpf.write(ecpf, address, data),
            }
        }
    }

    /// Puts a frame where it is to go: on the wire, or with those that wait for
    /// a function's buffers.
    fn leave(&mut self, output: Output) {
        match output {
            Output::Forward { vports, frame } => {
                for vport in (0..VPORTS).filter(|v| vports >> v & 1 != 0) {
                    match vport.checked_sub(1) {
                        None => self.sent.push_back(frame.clone()),
                        Some(func) => self.host.deliver(func, 0, &frame),
                    }
                }
            }
            Output::PacketIn { vport, frame } => self.ecpf.deliver(0, vport.into(), &frame),
            Output::Reply(_) | Output::Read { .. } | Output::Write { .. } => {}
        }
    }
}

/// The eSwitch manager's registers past the transport's. `LOST` is 0, as no
/// frame is dropped for want of a place to wait.
fn register(offset: u64, active: bool) -> u32 {
    use ecpf::regs;
    let pair = |low: u64, high: u32| low as u32 | high << 16;
    match offset {
        regs::VPORTS => VPORTS.into(),
        regs::ENTRIES => params::ENTRIES as u32,
        regs::CONNS => params::CONNS as u32,
        regs::PARSER => pair(params::PARSE_ROWS, params::PARSE_STEPS as u32),
        regs::KEY => params::KEY_BYTES as u32,
        regs::EXACT => pair(params::EXACT_BYTES, KEYSETS as u32),
        regs::EDITS => params::EDITS as u32,
        regs::FLOWS => {
            WAYS as u32
                | u32::from(MAX_SETS_LOG2) << regs::FLOWS_LOG2_SHIFT
                | u32::from(active) << regs::FLOWS_ACTIVE_SHIFT
        }
        _ => 0,
    }
}

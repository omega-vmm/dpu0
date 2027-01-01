//! A link's DMA, of any bytes: each read or write is made of bursts of whole
//! DWs, none across a 4 KiB page, and is done once they all are.

use ohm_sim::axi::{Burst, Op};
use ohm_sim::bridge::Bus;
use std::collections::BTreeMap;

const PAGE: u64 = 4096;

/// `len` bytes from `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub addr: u64,
    pub len: usize,
}

/// A read or write under way, and what it is for.
#[derive(Debug)]
struct Job<T> {
    tag: T,
    /// Its bursts still to be answered.
    open: usize,
    data: Vec<u8>,
    failed: bool,
}

/// What a burst has of its job: `len` bytes from `at`, after `skip` of its
/// first DW.
#[derive(Debug)]
struct Part {
    job: u64,
    at: usize,
    skip: usize,
    len: usize,
}

#[derive(Debug)]
pub struct Dma<T> {
    jobs: BTreeMap<u64, Job<T>>,
    parts: BTreeMap<u16, Part>,
    next_job: u64,
    next_id: u16,
}

impl<T> Default for Dma<T> {
    fn default() -> Self {
        Self {
            jobs: BTreeMap::new(),
            parts: BTreeMap::new(),
            next_job: 0,
            next_id: 0,
        }
    }
}

/// The first `len` bytes past the first `skip` of `spans`.
pub fn cut(spans: &[Span], mut skip: usize, mut len: usize) -> Vec<Span> {
    let mut out = Vec::new();
    for s in spans {
        let from = skip.min(s.len);
        let n = (s.len - from).min(len);
        skip -= from;
        len -= n;
        if n > 0 {
            out.push(Span {
                addr: s.addr.wrapping_add(from as u64),
                len: n,
            });
        }
    }
    out
}

impl<T> Dma<T> {
    /// Reads `spans`, a byte or more in all, as function `func`.
    pub fn read(&mut self, bus: &mut Bus, func: u8, tag: T, spans: &[Span]) {
        let len = spans.iter().map(|s| s.len).sum();
        self.start(bus, func, tag, spans, vec![0; len], false);
    }

    /// Writes `data` over `spans`, which are as long.
    pub fn write(&mut self, bus: &mut Bus, func: u8, tag: T, spans: &[Span], data: Vec<u8>) {
        self.start(bus, func, tag, spans, data, true);
    }

    fn start(
        &mut self,
        bus: &mut Bus,
        func: u8,
        tag: T,
        spans: &[Span],
        data: Vec<u8>,
        write: bool,
    ) {
        let (job, mut at, mut open) = (self.next_job, 0, 0);
        self.next_job += 1;
        for span in spans {
            let (mut addr, mut left) = (span.addr, span.len);
            while left > 0 {
                let len = left.min((PAGE - addr % PAGE) as usize);
                let skip = (addr % 4) as usize;
                let op = if write {
                    write_op(&data[at..at + len], skip)
                } else {
                    Op::Read((skip + len).div_ceil(4))
                };
                bus.burst(Burst {
                    id: self.next_id,
                    user: func,
                    addr: addr - skip as u64,
                    op,
                });
                let part = Part { job, at, skip, len };
                self.parts.insert(self.next_id, part);
                self.next_id = self.next_id.wrapping_add(1);
                open += 1;
                at += len;
                left -= len;
                addr = addr.wrapping_add(len as u64);
            }
        }
        let failed = false;
        let job_state = Job {
            tag,
            open,
            data,
            failed,
        };
        self.jobs.insert(job, job_state);
    }

    /// The next that is done: what it was for, and its bytes unless it failed.
    pub fn done(&mut self, bus: &mut Bus) -> Option<(T, Option<Vec<u8>>)> {
        while let Some(response) = bus.completion() {
            let Some(part) = self.parts.remove(&response.id) else {
                continue;
            };
            let Some(job) = self.jobs.get_mut(&part.job) else {
                continue;
            };
            match response.result {
                Err(_) => job.failed = true,
                Ok(dws) if !response.write => {
                    let bytes = dws.iter().flat_map(|dw| dw.to_le_bytes()).skip(part.skip);
                    let into = &mut job.data[part.at..part.at + part.len];
                    into.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
                }
                Ok(_) => {}
            }
            job.open -= 1;
            if job.open == 0 {
                let job = self.jobs.remove(&part.job).unwrap();
                return Some((job.tag, (!job.failed).then_some(job.data)));
            }
        }
        None
    }

    /// Whether any is under way for what `of` picks.
    pub fn any(&self, of: impl Fn(&T) -> bool) -> bool {
        self.jobs.values().any(|job| of(&job.tag))
    }

    /// Lets go of those for what `of` picks: none of them is then done.
    pub fn forget(&mut self, of: impl Fn(&T) -> bool) {
        self.jobs.retain(|_, job| !of(&job.tag));
    }
}

/// A write of `bytes` from byte `skip` of its first DW.
fn write_op(bytes: &[u8], skip: usize) -> Op {
    let dws = (skip + bytes.len()).div_ceil(4);
    let (mut data, mut strb) = (vec![0; dws], vec![0; dws]);
    for (i, &b) in (skip..).zip(bytes) {
        data[i / 4] |= u32::from(b) << (8 * (i % 4));
        strb[i / 4] |= 1 << (i % 4);
    }
    Op::Write { data, strb }
}

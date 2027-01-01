//! A split virtqueue (virtio 1.4, 2.7), a chain at a time: the available
//! index, a head, each descriptor of its chain; then, once the chain is used,
//! the used ring. It says what to read next, and is given what was there.

use super::dma::Span;

const F_NEXT: u16 = 1;
const F_WRITE: u16 = 2;
const F_INDIRECT: u16 = 4;

/// Its registers in the common configuration.
#[derive(Clone, Copy, Debug)]
pub struct Regs {
    pub size: u16,
    pub vector: u16,
    pub enable: bool,
    pub desc: u64,
    pub driver: u64,
    pub device: u64,
}

impl Regs {
    /// Where entry `index` of a ring is from its start, each `len` bytes.
    fn entry(&self, index: u16, len: u64) -> u64 {
        4 + len * u64::from(index & self.size.wrapping_sub(1))
    }

    fn descriptor(&self, index: u16) -> Option<Span> {
        (index < self.size).then(|| Span {
            addr: self.desc.wrapping_add(16 * u64::from(index)),
            len: 16,
        })
    }

    /// The available ring's flags.
    pub const fn flags(&self) -> Span {
        Span {
            addr: self.driver,
            len: 2,
        }
    }
}

/// A chain's buffers, those the device reads and those it writes.
#[derive(Debug, Default)]
pub struct Chain {
    head: u16,
    descriptors: u16,
    pub readable: Vec<Span>,
    pub writable: Vec<Span>,
}

/// The bytes of `spans`.
pub fn total(spans: &[Span]) -> usize {
    spans.iter().map(|s| s.len).sum()
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Idle,
    /// It reads the available index, a head, or a descriptor.
    Index,
    Head,
    Descriptor(Chain),
    /// A chain is read; and the device has taken it.
    Ready(Chain),
    Taken(Chain),
}

/// A queue that a driver has broken, or whose rings cannot be read.
#[derive(Clone, Copy, Debug)]
pub struct Broken;

#[derive(Debug)]
pub struct Queue {
    /// The available index is to be read: at first, and as it is notified.
    pub kicked: bool,
    available: u16,
    next: u16,
    used: u16,
    state: State,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            kicked: true,
            available: 0,
            next: 0,
            used: 0,
            state: State::Idle,
        }
    }
}

impl Queue {
    /// What to read for the next chain, if it has none and is not reading.
    pub fn look(&mut self, regs: &Regs) -> Option<Span> {
        if !matches!(self.state, State::Idle) {
            return None;
        }
        let at = if self.kicked {
            self.kicked = false;
            self.state = State::Index;
            2
        } else if self.next != self.available {
            self.state = State::Head;
            regs.entry(self.next, 2)
        } else {
            return None;
        };
        Some(Span {
            addr: regs.driver.wrapping_add(at),
            len: 2,
        })
    }

    /// Takes what it read, if it was read, and returns what to read next.
    pub fn came(&mut self, regs: &Regs, data: Option<&[u8]>) -> Result<Option<Span>, Broken> {
        let data = data.ok_or(Broken)?;
        let half = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
        match std::mem::take(&mut self.state) {
            State::Index => self.available = half(0),
            State::Head => {
                let head = half(0);
                self.next = self.next.wrapping_add(1);
                self.state = State::Descriptor(Chain {
                    head,
                    ..Chain::default()
                });
                return regs.descriptor(head).ok_or(Broken).map(Some);
            }
            State::Descriptor(mut chain) => {
                let span = Span {
                    addr: u64::from_le_bytes(data[..8].try_into().unwrap()),
                    len: u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize,
                };
                let (flags, next) = (half(12), half(14));
                chain.descriptors += 1;
                let write = flags & F_WRITE != 0;
                if flags & F_INDIRECT != 0
                    || chain.descriptors > regs.size
                    || !write && !chain.writable.is_empty()
                {
                    return Err(Broken);
                }
                if write {
                    chain.writable.push(span);
                } else {
                    chain.readable.push(span);
                }
                if flags & F_NEXT != 0 {
                    self.state = State::Descriptor(chain);
                    return regs.descriptor(next).ok_or(Broken).map(Some);
                }
                self.state = State::Ready(chain);
            }
            state => self.state = state,
        }
        Ok(None)
    }

    /// The chain read, which the device then has until it is `used`.
    pub fn take(&mut self) -> Option<&Chain> {
        self.state = match std::mem::take(&mut self.state) {
            State::Ready(chain) => State::Taken(chain),
            state => {
                self.state = state;
                return None;
            }
        };
        self.taken()
    }

    /// The chain the device has.
    pub const fn taken(&self) -> Option<&Chain> {
        match &self.state {
            State::Taken(chain) => Some(chain),
            _ => None,
        }
    }

    /// Uses the chain the device has, `len` bytes written to it: the writes
    /// that say so, in order.
    pub fn used(&mut self, regs: &Regs, len: usize) -> Vec<(Span, Vec<u8>)> {
        let State::Taken(chain) = std::mem::take(&mut self.state) else {
            return Vec::new();
        };
        let element = [u32::from(chain.head), len as u32].map(u32::to_le_bytes);
        let write = |at: u64, data: Vec<u8>| {
            let addr = regs.device.wrapping_add(at);
            let len = data.len();
            (Span { addr, len }, data)
        };
        let element = write(regs.entry(self.used, 8), element.concat());
        self.used = self.used.wrapping_add(1);
        vec![element, write(2, self.used.to_le_bytes().to_vec())]
    }
}

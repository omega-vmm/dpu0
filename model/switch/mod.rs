//! dpu0's eSwitch, as what happens to a frame: the executable specification.
//!
//! Frames and the eSwitch manager's commands go in whole, and what is to be
//! done about them comes out: frames to send, replies to commands, and reads
//! and writes of the DPU OS's memory. It has no notion of time, and does no
//! I/O. Start at [`Switch`]; [`wire`] has every byte layout that software
//! shares with the chip.
//!
//! It is a crate of its own, to test without ohm or Verilator (`cargo test` in
//! this folder), and a module of the chip's model, by `pub mod switch;`.

mod edit;
mod exact;
mod memory;
mod parser;
mod reset_program;
mod rules;
mod sizes;
#[allow(
    clippy::module_inception,
    reason = "the folder is the switch's crate too"
)]
mod switch;
#[cfg(test)]
mod tests;
pub mod wire;

pub use sizes::Sizes;
pub use switch::{Output, ReadId, Switch};

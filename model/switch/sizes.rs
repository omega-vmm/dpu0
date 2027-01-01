//! How big the switch's tables are: `[chip.params]` of ohm.toml.

/// The sizes that software sees. The default is ohm.toml's small chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    /// The uplink and the host's functions.
    pub vports: u8,
    /// `ENTRIES`: the rules of the ternary table.
    pub rules: u16,
    /// `CONNS`: the entries of the chip's own exact table.
    pub exact_entries: u16,
    /// `KEY_BYTES`: a frame's key.
    pub key_bytes: usize,
    /// `EXACT_BYTES`: a value in the exact table.
    pub exact_bytes: usize,
    /// `EDITS`: header edits, of which number 0 is none.
    pub edits: u16,
    /// `PARSE_ROWS`: the rows of a parser program.
    pub parse_rows: u16,
    /// `PARSE_STEPS`: the rows that a frame goes through at most.
    pub parse_steps: u16,
}

impl Default for Sizes {
    fn default() -> Self {
        Self {
            vports: 4,
            rules: 16,
            exact_entries: 1024,
            key_bytes: 32,
            exact_bytes: 16,
            edits: 64,
            parse_rows: 32,
            parse_steps: 4,
        }
    }
}

impl Sizes {
    /// Panics if no chip can have these sizes.
    pub(super) fn check(&self) {
        assert!((1..=8).contains(&self.vports), "{self:?}");
        assert!(matches!(self.key_bytes, 32 | 64 | 128), "{self:?}");
        // From a connection's to what an entry in memory has room for.
        assert!((13..=40).contains(&self.exact_bytes), "{self:?}");
        assert!(self.exact_bytes <= self.key_bytes, "{self:?}");
        assert!(self.exact_entries >= 4, "{self:?}");
        assert!(self.exact_entries.is_power_of_two(), "{self:?}");
        assert!(self.edits.is_power_of_two(), "{self:?}");
        assert!(self.parse_rows >= 16, "{self:?}");
    }
}

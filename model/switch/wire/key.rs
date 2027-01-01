//! A frame's key: what rules match. The parser's program from reset fills it
//! as below. Another program has a layout of its own, but for [`VPORT`],
//! [`CHAIN`] and [`STATE`], which the switch itself writes, and [`FLAGS`] and
//! [`FLAGS2`], which a program only sets bits of. A field that the frame has
//! not is zeros.

/// The vport that the frame came in on.
pub const VPORT: usize = 0;
pub const FLAGS: usize = 1;
pub const DST_MAC: usize = 2;
pub const SRC_MAC: usize = 8;
pub const ETHERTYPE: usize = 14;
/// IPv4's protocol, or the low byte of ARP's opcode.
pub const IP_PROTO: usize = 16;
/// Zero in the first lookup, and the rule's chain in the second.
pub const CHAIN: usize = 17;
/// Zero in the first lookup, and the exact entry's state in the second: for a
/// connection, the `CT_*` bits.
pub const STATE: usize = 18;
/// More flags, for a program's own use.
pub const FLAGS2: usize = 19;
/// IPv4's source, or ARP's sender.
pub const IP_SRC: usize = 20;
/// IPv4's destination, or ARP's target.
pub const IP_DST: usize = 24;
pub const SRC_PORT: usize = 28;
pub const DST_PORT: usize = 30;

/// Flags of [`FLAGS`].
pub const IPV4: u8 = 1 << 0;
/// The frame has ports: without this it has no connection, in any program.
pub const L4: u8 = 1 << 1;
/// Any fragment, and the first.
pub const FRAG: u8 = 1 << 2;
pub const FIRST_FRAG: u8 = 1 << 3;
/// ARP, for IPv4 over Ethernet.
pub const ARP: u8 = 1 << 4;

/// Connection states: tracked, established, and in the reply's direction.
pub const CT_TRACKED: u8 = 1 << 0;
pub const CT_ESTABLISHED: u8 = 1 << 1;
pub const CT_REPLY: u8 = 1 << 2;

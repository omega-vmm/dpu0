package dpu0_pkg;

  localparam int QSIZE = 128;

  localparam logic [63:0] FEATURES = virtio_pkg::F_PLATFORM;

  // A frame's key, as dpu0_parser parses it from its first beat, byte k of
  // the key in bits 8k + 7:8k:
  //   0      ingress vport
  //   1      KEY_IPV4 | KEY_L4 | KEY_FRAG | KEY_FIRST_FRAG | KEY_ARP
  //   2-7    destination MAC        8-13   source MAC
  //   14-15  EtherType              16     IPv4 protocol
  //   20-23  IPv4 source            24-27  IPv4 destination
  //   28-29  TCP or UDP source port 30-31  TCP or UDP destination port
  // in the frame's byte order, and zero where the frame has no such field:
  // IPv4's without an IPv4 header, the ports' without KEY_L4, which an
  // IPv4 header without options gives to a TCP or UDP datagram's first
  // fragment. KEY_FRAG marks any IPv4 fragment and KEY_FIRST_FRAG the
  // first, as tc flower's ip_flags frag and firstfrag do. KEY_ARP marks
  // ARP for IPv4 over Ethernet, whose opcode's low byte and sender's and
  // target's IPv4 addresses are where IPv4's protocol and addresses are, as
  // tc flower's arp_op, arp_sip and arp_tip are OVS's.
  localparam int KEY_DWS = 8;
  localparam int KEY_W   = 32 * KEY_DWS;

  localparam logic [7:0] KEY_IPV4 = 8'h01;
  localparam logic [7:0] KEY_L4   = 8'h02;
  localparam logic [7:0] KEY_FRAG = 8'h04;
  localparam logic [7:0] KEY_FIRST_FRAG = 8'h08;
  localparam logic [7:0] KEY_ARP  = 8'h10;

  // The packet buffer: SLOTS slots of SLOT_BEATS beats, a frame to a slot.
  localparam int BEAT       = 64;
  localparam int SLOTS      = 64;
  localparam int SLOT_BEATS = 32;
  localparam int SLOT_W     = $clog2(SLOTS);
  localparam int BEAT_W     = $clog2(SLOT_BEATS);
  localparam int BUF_W      = SLOT_W + BEAT_W;
  localparam int LEN_W      = $clog2(BEAT * SLOT_BEATS) + 1;

  // The frames each vport's queue and the CPU port's hold, beyond which a
  // frame for it is dropped. The queues and those of the ingresses and the
  // egresses take fewer than SLOTS: a frame always has a slot.
  localparam int QDEPTH = 8;

  // A frame in the packet buffer: its slot and bytes, and the vport it came
  // in on or, a packet-out, is to go out of.
  typedef struct packed {
    logic [SLOT_W-1:0] slot;
    logic [LEN_W-1:0]  len;
    logic [2:0]        vport;
  } desc_t;

  localparam int ENTRIES = 16;
  localparam int IDX_W   = $clog2(ENTRIES);

  // A rule's action: the vports it forwards to, bit v vport v's, or none,
  // to drop.
  typedef struct packed {
    logic [7:0] vports;
  } action_t;

endpackage

package dpu0_pkg;

  localparam int QSIZE = 128;

  localparam logic [63:0] FEATURES = virtio_pkg::F_PLATFORM;

  // A frame's key, as dpu0_ingress parses it, byte k of the key in bits
  // 8k + 7:8k:
  //   0      ingress vport
  //   1      KEY_IPV4 | KEY_L4 | KEY_FRAG | KEY_FIRST_FRAG
  //   2-7    destination MAC        8-13   source MAC
  //   14-15  EtherType              16     IPv4 protocol
  //   20-23  IPv4 source            24-27  IPv4 destination
  //   28-29  TCP or UDP source port 30-31  TCP or UDP destination port
  // in the frame's byte order, and zero where the frame has no such field:
  // IPv4's without an IPv4 header, the ports' without KEY_L4, which an
  // IPv4 header without options gives to a TCP or UDP datagram's first
  // fragment. KEY_FRAG marks any IPv4 fragment and KEY_FIRST_FRAG the
  // first, as tc flower's ip_flags frag and firstfrag do.
  localparam int KEY_DWS = 8;
  localparam int KEY_W   = 32 * KEY_DWS;

  localparam logic [7:0] KEY_IPV4 = 8'h01;
  localparam logic [7:0] KEY_L4   = 8'h02;
  localparam logic [7:0] KEY_FRAG = 8'h04;
  localparam logic [7:0] KEY_FIRST_FRAG = 8'h08;

  // The frame's DWs held while its key is looked up: through the ports.
  localparam int HEAD_DWS = 10;

  // The tag ahead of each frame on the CPU port, a DW: the vport it came in
  // on, for a packet-in, or is to go out of, for a packet-out, in its low 16
  // bits, as little-endian bytes, the rest zero.
  localparam int TAG_LEN = 4;

  localparam int ENTRIES = 16;
  localparam int IDX_W   = $clog2(ENTRIES);

  typedef struct packed {
    logic       drop;
    logic [2:0] vport;
  } action_t;

endpackage

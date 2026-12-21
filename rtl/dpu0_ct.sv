// The eSwitch's connection table, as a BlueField's conntrack offload:
// CONNS connections that software has established, each a zone and one
// direction's IPv4 TCP or UDP 5-tuple, the IPv4 protocol, addresses and
// ports of a key (dpu0_pkg), and whether that direction is the reply's. A
// key looked up in zone `zone` hits the connection with its zone and tuple.
// Each connection counts the frames that hit it and their bytes.
//
// Its commands, those of cmd with ct (dpu0_pkg); entry_packets and
// entry_bytes are entry cmd.entry's counters.
module dpu0_ct
  import dpu0_pkg::*;
(
    input  logic              clk,
    input  logic              rst,

    input  cmd_t              cmd,
    output logic [63:0]       entry_packets,
    output logic [63:0]       entry_bytes,

    input  logic [KEY_W-1:0]  key,
    input  logic [15:0]       zone,
    output logic              hit,
    output logic [CONN_W-1:0] hit_index,
    output logic              hit_reply,

    // A frame that hit a connection: count_index's, count_bytes long.
    input  logic              count,
    input  logic [CONN_W-1:0] count_index,
    input  logic [15:0]       count_bytes
);

  // A zone and its key's IPv4 protocol, addresses and ports.
  localparam int TUPLE_W = 16 + 8 + 96;

  logic [TUPLE_W-1:0] tuple_q[CONNS];
  logic               valid_q[CONNS], reply_q[CONNS];
  logic [63:0]        packets_q[CONNS], bytes_q[CONNS];

  logic [TUPLE_W-1:0] t;

  assign t = {zone, key[8*KEY_IP_PROTO+:8], key[8*KEY_IP_SRC+:96]};

  always_comb begin
    hit       = 1'b0;
    hit_index = '0;
    hit_reply = 1'b0;
    for (int e = 0; e < CONNS; e++) begin
      if (valid_q[e] && tuple_q[e] == t) begin
        hit       = 1'b1;
        hit_index = CONN_W'(e);
        hit_reply = reply_q[e];
      end
    end
  end

  logic              set, del;
  logic [CONN_W-1:0] entry;

  assign set           = cmd.ct && cmd.set;
  assign del           = cmd.ct && cmd.del;
  assign entry         = cmd.entry[CONN_W-1:0];
  assign entry_packets = packets_q[entry];
  assign entry_bytes   = bytes_q[entry];

  always_ff @(posedge clk) begin
    if (rst) begin
      for (int e = 0; e < CONNS; e++) begin
        valid_q[e]   <= 1'b0;
        packets_q[e] <= '0;
        bytes_q[e]   <= '0;
      end
    end else begin
      if (count) begin
        packets_q[count_index] <= packets_q[count_index] + 64'd1;
        bytes_q[count_index]   <= bytes_q[count_index] + 64'(count_bytes);
      end
      if (set) begin
        tuple_q[entry]   <= {cmd.zone, cmd.key[8*KEY_IP_PROTO+:8], cmd.key[8*KEY_IP_SRC+:96]};
        reply_q[entry]   <= cmd.reply;
        valid_q[entry]   <= 1'b1;
        packets_q[entry] <= '0;
        bytes_q[entry]   <= '0;
      end
      if (del) valid_q[entry] <= 1'b0;
    end
  end

  logic unused;
  assign unused = ^{cmd.entry[15:CONN_W], cmd.key, cmd.mask, cmd.action, key};

endmodule

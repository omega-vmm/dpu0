// The eSwitch's connection table, as a BlueField's conntrack offload:
// CONNS connections that software has established, each a zone and one
// direction's IPv4 TCP or UDP 5-tuple (conn_t), and whether that direction
// is the reply's. It is a hash table in RAM, CT_WAYS connections to a set,
// so that a connection has a place only while its set has one.
//
// A connection is looked up each cycle, and four cycles after, whether it is
// there, where, and its reply; and place, where it is or could be put, if
// there is room. An entry is its set, then its way. set puts a connection in
// entry `entry` and del takes that entry's out; one looked up in the two
// cycles before may miss either.
//
// rst empties it, a set a cycle once it is over: until ready, none is there.
module dpu0_ct
  import dpu0_pkg::*;
(
    input  logic              clk,
    input  logic              rst,
    output logic              ready,

    input  conn_t             conn,
    output logic              hit,
    output logic              hit_reply,
    output logic              room,
    output logic [CONN_W-1:0] place,

    input  logic              set,
    input  logic              del,
    input  logic [CONN_W-1:0] entry,
    input  conn_t             set_conn,
    input  logic              set_reply
);

  localparam int WAY_W = $clog2(CT_WAYS);
  localparam int SET_W = CONN_W - WAY_W;

  typedef struct packed {
    logic  valid;
    logic  reply;
    conn_t conn;
  } entry_t;

  // Bit b of a connection's set is the parity of its bits in HASH[b]: the
  // remainder of the connection by a primitive polynomial of degree SET_W,
  // POLY and x^SET_W, so that connections that differ in SET_W bits in a row
  // or fewer are in sets of their own.
  function automatic int poly();
    case (SET_W)
      8:       return 'h1d;
      9:       return 'h11;
      10:      return 'h09;
      11:      return 'h05;
      12:      return 'h53;
      13:      return 'h1b;
      default: return 0;
    endcase
  endfunction

  localparam int POLY = poly();

  typedef logic [SET_W-1:0][$bits(conn_t)-1:0] hash_t;

  function automatic hash_t hash_masks();
    logic [SET_W-1:0] r;
    r = SET_W'(1);
    for (int i = 0; i < $bits(conn_t); i++) begin
      for (int b = 0; b < SET_W; b++) hash_masks[b][i] = r[b];
      r = {r[SET_W-2:0], 1'b0} ^ (r[SET_W-1] ? SET_W'(POLY) : '0);
    end
  endfunction

  localparam hash_t HASH = hash_masks();

  if (POLY == 0 || 1 << CONN_W != CONNS) begin : g_check
    $error("CONNS is %0d, not a power of two from 1024 to 32768", CONNS);
  end

  // The connection in each stage: its set known, its set read, and its
  // set compared with it.
  logic [SET_W-1:0]   set1_q, set2_q, set3_q;
  conn_t              conn1_q, conn2_q;
  logic [CT_WAYS-1:0] match_q, reply_q, free_q;
  entry_t             ways[CT_WAYS];

  // The set to empty.
  logic [SET_W-1:0] sweep_q;

  for (genvar w = 0; w < CT_WAYS; w++) begin : g_way
    logic   here;
    entry_t wdata;

    assign here = entry[WAY_W-1:0] == WAY_W'(w);

    always_comb begin
      wdata = '0;
      if (ready && set) wdata = '{valid: 1'b1, reply: set_reply, conn: set_conn};
    end

    sdpram #(
        .WORDS(1 << SET_W),
        .W    ($bits(entry_t))
    ) u_ram (
        .clk,
        .we   (!ready || (set || del) && here),
        .waddr(ready ? entry[CONN_W-1:WAY_W] : sweep_q),
        .wdata,
        .re   (1'b1),
        .raddr(set1_q),
        .rdata(ways[w])
    );
  end

  // The way it is in, or else the first free.
  logic [CT_WAYS-1:0] from;
  logic [WAY_W-1:0]   way;

  assign from = match_q != '0 ? match_q : free_q;

  always_comb begin
    way = '0;
    for (int w = CT_WAYS - 1; w >= 0; w--) if (from[w]) way = WAY_W'(w);
  end

  always_ff @(posedge clk) begin
    for (int b = 0; b < SET_W; b++) set1_q[b] <= ^(conn & HASH[b]);
    set2_q  <= set1_q;
    set3_q  <= set2_q;
    conn1_q <= conn;
    conn2_q <= conn1_q;
    for (int w = 0; w < CT_WAYS; w++) begin
      match_q[w] <= ready && ways[w].valid && ways[w].conn == conn2_q;
      reply_q[w] <= ways[w].reply;
      free_q[w]  <= ready && !ways[w].valid;
    end
    hit       <= match_q != '0;
    hit_reply <= (match_q & reply_q) != '0;
    room      <= from != '0;
    place     <= {set3_q, way};

    if (rst) begin
      ready   <= 1'b0;
      sweep_q <= '0;
    end else if (!ready) begin
      sweep_q <= sweep_q + 1'b1;
      ready   <= sweep_q == '1;
    end
  end

endmodule

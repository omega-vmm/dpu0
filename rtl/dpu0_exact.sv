// The eSwitch's exact table, a P4 table of exact matches, or many: CONNS
// entries, each a match (exact_t), a table's number and a value of
// EXACT_BYTES, and its result (result_t). The connections that conntrack has
// established are a table of it for each zone. It is a hash table in RAM,
// EXACT_WAYS entries to a set, so that a match has a place only while its set
// has one.
//
// A match is looked up each cycle, and four cycles after, whether it is
// there, where, and its result; and place, where it is or could be put, if
// there is room. An entry is its set, then its way. set puts a match in
// entry `entry` and del takes that entry's out; one looked up in the two
// cycles before may miss either.
//
// As a cache (dpu0_flows), an entry has a home, its place in memory, and a
// match for which there is no room has that of another, way `victim` of its
// set: home is the home of the entry at `place`.
//
// rst empties it, a set a cycle once it is over: until ready, none is there.
module dpu0_exact
  import dpu0_pkg::*;
(
    input  logic              clk,
    input  logic              rst,
    output logic              ready,

    input  exact_t            match,
    output logic              hit,
    output result_t           hit_result,
    output logic              room,
    output logic [CONN_W-1:0] place,
    output home_t             home,
    input  logic [$clog2(EXACT_WAYS)-1:0] victim,

    input  logic              set,
    input  logic              del,
    input  logic [CONN_W-1:0] entry,
    input  exact_t            set_match,
    input  result_t           set_result,
    input  home_t             set_home
);

  localparam int WAY_W = $clog2(EXACT_WAYS);
  localparam int SET_W = CONN_W - WAY_W;

  typedef struct packed {
    logic    valid;
    result_t result;
    home_t   home;
    exact_t  match;
  } entry_t;

  // Bit b of a match's set is the parity of its bits in HASH[b]: the
  // remainder of the match by a primitive polynomial of degree SET_W,
  // POLY and x^SET_W, so that matches that differ in SET_W bits in a row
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

  typedef logic [SET_W-1:0][$bits(exact_t)-1:0] hash_t;

  function automatic hash_t hash_masks();
    logic [SET_W-1:0] r;
    r = SET_W'(1);
    for (int i = 0; i < $bits(exact_t); i++) begin
      for (int b = 0; b < SET_W; b++) hash_masks[b][i] = r[b];
      r = {r[SET_W-2:0], 1'b0} ^ (r[SET_W-1] ? SET_W'(POLY) : '0);
    end
  endfunction

  localparam hash_t HASH = hash_masks();

  if (POLY == 0 || 1 << CONN_W != CONNS) begin : g_check
    $error("CONNS is %0d, not a power of two from 1024 to 32768", CONNS);
  end

  // The match in each stage: its set known, its set read, and its
  // set compared with it.
  logic [SET_W-1:0]   set1_q, set2_q, set3_q;
  exact_t                match1_q, match2_q;
  logic [EXACT_WAYS-1:0] here_q, free_q;
  result_t               result_q[EXACT_WAYS];
  home_t                 homes_q[EXACT_WAYS];
  entry_t             ways[EXACT_WAYS];

  // The set to empty.
  logic [SET_W-1:0] sweep_q;

  for (genvar w = 0; w < EXACT_WAYS; w++) begin : g_way
    logic   here;
    entry_t wdata;

    assign here = entry[WAY_W-1:0] == WAY_W'(w);

    always_comb begin
      wdata = '0;
      if (ready && set) wdata = '{valid: 1'b1, result: set_result, home: set_home, match: set_match};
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

  // The way it is in, or else the first free, or else the victim.
  logic [EXACT_WAYS-1:0] from;
  logic [WAY_W-1:0]   way;

  assign from = here_q != '0 ? here_q : free_q;

  // The result of the way it is in, which is one at most.
  result_t found;

  always_comb begin
    found = '0;
    for (int w = 0; w < EXACT_WAYS; w++) begin
      if (here_q[w]) found |= result_q[w];
    end
  end

  always_comb begin
    way = from != '0 ? '0 : victim;
    for (int w = EXACT_WAYS - 1; w >= 0; w--) if (from[w]) way = WAY_W'(w);
  end

  always_ff @(posedge clk) begin
    for (int b = 0; b < SET_W; b++) set1_q[b] <= ^(match & HASH[b]);
    set2_q  <= set1_q;
    set3_q  <= set2_q;
    match1_q <= match;
    match2_q <= match1_q;
    for (int w = 0; w < EXACT_WAYS; w++) begin
      here_q[w]   <= ready && ways[w].valid && ways[w].match == match2_q;
      result_q[w] <= ways[w].result;
      homes_q[w]  <= ways[w].home;
      free_q[w]  <= ready && !ways[w].valid;
    end
    hit        <= here_q != '0;
    hit_result <= found;
    room      <= from != '0;
    place     <= {set3_q, way};
    home      <= homes_q[way];

    if (rst) begin
      ready   <= 1'b0;
      sweep_q <= '0;
    end else if (!ready) begin
      sweep_q <= sweep_q + 1'b1;
      ready   <= sweep_q == '1;
    end
  end

endmodule

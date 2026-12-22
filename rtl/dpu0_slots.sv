// The packet buffer's free slots (dpu0_esw): one is at hand on `slot` while
// `valid`, and with `take` is taken. give puts slots back, any number in a
// cycle. rst_n frees them all.
//
// To find a free slot of many and then mark it taken is too long for a
// cycle. So the even slots and the odd ones each find theirs by themselves,
// in a cycle, and mark it in the next, and are taken from in turn: a slot a
// cycle, while both have some.
module dpu0_slots
  import dpu0_pkg::*;
(
    input  logic              clk,
    input  logic              rst_n,
    output logic              valid,
    output logic [SLOT_W-1:0] slot,
    input  logic              take,
    input  logic [SLOTS-1:0]  give,

    // Those free, and those at hand.
    output logic [SLOTS-1:0]  free
);

  localparam int HALF = SLOTS / 2;
  localparam int HW   = SLOT_W - 1;

  logic [1:0]         hand_valid_q;
  logic [1:0][HW-1:0] hand_q;
  logic               turn_q, half;

  assign half  = hand_valid_q[turn_q] ? turn_q : !turn_q;
  assign valid = hand_valid_q != '0;
  assign slot  = {hand_q[half], half};

  always_ff @(posedge clk) begin
    if (!rst_n) turn_q <= 1'b0;
    else if (take) turn_q <= !half;
  end

  for (genvar h = 0; h < 2; h++) begin : g_half
    // The free slots but that at hand, and the lowest of them: a tree, whose
    // node n has nodes 2n and 2n + 1 below it, and slot s at HALF + s.
    logic [HALF-1:0]           free_q, given, at_hand, moved;
    logic [2*HALF-1:1]         any;
    logic [2*HALF-1:1][HW-1:0] lowest;

    for (genvar s = 0; s < HALF; s++) begin : g_leaf
      assign any[HALF+s]    = free_q[s];
      assign lowest[HALF+s] = HW'(s);
      assign given[s]       = give[2*s+h];
      assign free[2*s+h]    = free_q[s] || at_hand[s];
    end
    for (genvar n = 1; n < HALF; n++) begin : g_node
      assign any[n]    = any[2*n] || any[2*n+1];
      assign lowest[n] = any[2*n] ? lowest[2*n] : lowest[2*n+1];
    end

    // The one found, free until it moves to hand, once there is none there:
    // of each two cycles, one takes and one moves. None is found as it does,
    // as it would be the same.
    logic          found_valid_q, move;
    logic [HW-1:0] found_q;

    assign move    = found_valid_q && !hand_valid_q[h];
    assign moved   = {HALF{move}} & HALF'(1) << found_q;
    assign at_hand = {HALF{hand_valid_q[h]}} & HALF'(1) << hand_q[h];

    always_ff @(posedge clk) begin
      found_q <= lowest[1];
      if (move) hand_q[h] <= found_q;
      if (!rst_n) begin
        free_q          <= '1;
        found_valid_q   <= 1'b0;
        hand_valid_q[h] <= 1'b0;
      end else begin
        free_q        <= free_q & ~moved | given;
        found_valid_q <= any[1] && !move;
        if (move) hand_valid_q[h] <= 1'b1;
        else if (take && half == 1'(h)) hand_valid_q[h] <= 1'b0;
      end
    end
  end

endmodule

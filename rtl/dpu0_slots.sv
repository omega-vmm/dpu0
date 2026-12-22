// The packet buffer's free slots (dpu0_esw): one is at hand on `slot` while
// `valid`, and with `take` is taken. give puts slots back, any number in a
// cycle. rst_n frees them all.
module dpu0_slots
  import dpu0_pkg::*;
(
    input  logic              clk,
    input  logic              rst_n,
    output logic              valid,
    output logic [SLOT_W-1:0] slot,
    input  logic              take,
    input  logic [SLOTS-1:0]  give,

    // Those free, and that at hand.
    output logic [SLOTS-1:0]  free
);

  // The free slots but that at hand, and the lowest of them: a tree, whose
  // node n has nodes 2n and 2n + 1 below it, and slot s at SLOTS + s.
  logic [SLOTS-1:0]                free_q;
  logic [2*SLOTS-1:1]              any;
  logic [2*SLOTS-1:1][SLOT_W-1:0]  lowest;

  for (genvar s = 0; s < SLOTS; s++) begin : g_leaf
    assign any[SLOTS+s]    = free_q[s];
    assign lowest[SLOTS+s] = SLOT_W'(s);
  end
  for (genvar n = 1; n < SLOTS; n++) begin : g_node
    assign any[n]    = any[2*n] || any[2*n+1];
    assign lowest[n] = any[2*n] ? lowest[2*n] : lowest[2*n+1];
  end

  logic             next;
  logic [SLOTS-1:0] at_hand, moved;

  assign next    = any[1] && (!valid || take);
  assign moved   = {SLOTS{next}} & SLOTS'(1) << lowest[1];
  assign at_hand = {SLOTS{valid}} & SLOTS'(1) << slot;
  assign free    = free_q | at_hand;

  always_ff @(posedge clk) begin
    if (next) slot <= lowest[1];
    if (!rst_n) begin
      free_q <= '1;
      valid  <= 1'b0;
    end else begin
      free_q <= free_q & ~moved | give;
      valid  <= any[1] || valid && !take;
    end
  end

endmodule

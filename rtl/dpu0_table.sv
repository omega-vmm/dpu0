// The eSwitch's flow table, a P4 ternary table: ENTRIES rules, each a key
// and mask (dpu0_pkg) and an action, to forward to vports or drop. A key
// looked up takes the action of the lowest numbered valid rule it matches
// where the rule's mask is set, or misses. It looks LOOKUPS keys up each
// cycle, and has what each hit two cycles after.
//
// set puts cmd's rule in cmd's entry, and del takes the entry's out.
module dpu0_table
  import dpu0_pkg::*;
#(
    parameter int LOOKUPS
) (
    input  logic             clk,
    input  logic             rst,

    input  logic             set,
    input  logic             del,
    input  cmd_t             cmd,

    input  logic [KEY_W-1:0] key       [LOOKUPS],
    output logic             hit       [LOOKUPS],
    output logic [IDX_W-1:0] hit_index [LOOKUPS],
    output action_t          hit_action[LOOKUPS]
);

  logic [KEY_W-1:0]   key_q[ENTRIES], mask_q[ENTRIES];
  logic [ENTRIES-1:0] valid_q;
  action_t            act_q[ENTRIES];

  for (genvar l = 0; l < LOOKUPS; l++) begin : g_lookup
    logic [ENTRIES-1:0] match_q;

    // The lowest rule matched: a tree, as dpu0_slots's.
    logic [2*ENTRIES-1:1]            any;
    logic [2*ENTRIES-1:1][IDX_W-1:0] index;
    action_t                         action[2*ENTRIES-1:1];

    for (genvar e = 0; e < ENTRIES; e++) begin : g_leaf
      assign any[ENTRIES+e]    = match_q[e];
      assign index[ENTRIES+e]  = IDX_W'(e);
      assign action[ENTRIES+e] = act_q[e];
    end
    for (genvar n = 1; n < ENTRIES; n++) begin : g_node
      assign any[n]    = any[2*n] || any[2*n+1];
      assign index[n]  = any[2*n] ? index[2*n] : index[2*n+1];
      assign action[n] = any[2*n] ? action[2*n] : action[2*n+1];
    end

    always_ff @(posedge clk) begin
      for (int e = 0; e < ENTRIES; e++) begin
        match_q[e] <= valid_q[e] && ((key[l] ^ key_q[e]) & mask_q[e]) == '0;
      end
      hit[l]        <= any[1];
      hit_index[l]  <= index[1];
      hit_action[l] <= action[1];
    end
  end

  logic [IDX_W-1:0] entry;

  assign entry = cmd.entry[IDX_W-1:0];

  always_ff @(posedge clk) begin
    if (set) begin
      key_q[entry]  <= cmd.key;
      mask_q[entry] <= cmd.mask;
      act_q[entry]  <= cmd.action;
    end
    if (rst) begin
      valid_q <= '0;
    end else begin
      if (set) valid_q[entry] <= 1'b1;
      if (del) valid_q[entry] <= 1'b0;
    end
  end

  logic unused;
  assign unused = ^{cmd.valid, cmd.exact, cmd.op, cmd.entry[15:IDX_W], cmd.match, cmd.result,
                    cmd.parser, cmd.keyset, cmd.edit, cmd.edits, cmd.picks, cmd.row, cmd.sel, cmd.flows,
                    cmd.base, cmd.log2};

endmodule

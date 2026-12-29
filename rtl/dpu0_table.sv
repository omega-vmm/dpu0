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
    logic [ENTRIES-1:0] match_q, first;
    logic [IDX_W-1:0]   index;
    action_t            action;

    assign first = match_q & (~match_q + 1'b1);

    always_comb begin
      index  = '0;
      action = '0;
      for (int e = 0; e < ENTRIES; e++) begin
        index  |= {IDX_W{first[e]}} & IDX_W'(e);
        action |= {$bits(action_t) {first[e]}} & act_q[e];
      end
    end

    always_ff @(posedge clk) begin
      for (int e = 0; e < ENTRIES; e++) begin
        match_q[e] <= valid_q[e] && ((key[l] ^ key_q[e]) & mask_q[e]) == '0;
      end
      hit[l]        <= match_q != '0;
      hit_index[l]  <= index;
      hit_action[l] <= action;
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
  assign unused = ^{cmd.valid, cmd.ct, cmd.op, cmd.entry[15:IDX_W], cmd.zone, cmd.reply,
                    cmd.parser, cmd.row, cmd.sel};

endmodule

// The eSwitch's flow table, a P4 ternary table: ENTRIES rules, each a key
// and mask (dpu0_pkg) and an action, to forward to a vport or drop. A key
// looked up takes the action of the lowest numbered valid rule it matches
// where the rule's mask is set, or misses. Each rule counts the frames that
// take it and their bytes.
//
// Its commands (dpu0_ctrl): set puts a rule in entry `entry`, its counters
// cleared; del takes entry `entry`'s out; entry_packets and entry_bytes are
// its counters.
module dpu0_table
  import dpu0_pkg::*;
(
    input  logic             clk,
    input  logic             rst,

    input  logic             set,
    input  logic             del,
    input  logic [IDX_W-1:0] entry,
    input  logic [KEY_W-1:0] set_key,
    input  logic [KEY_W-1:0] set_mask,
    input  action_t          set_action,
    output logic [63:0]      entry_packets,
    output logic [63:0]      entry_bytes,

    input  logic [KEY_W-1:0] key,
    output logic             hit,
    output logic [IDX_W-1:0] hit_index,
    output action_t          hit_action,

    // A frame that took a rule: count_index's, count_bytes long.
    input  logic             count,
    input  logic [IDX_W-1:0] count_index,
    input  logic [15:0]      count_bytes
);

  logic [KEY_W-1:0] key_q[ENTRIES], mask_q[ENTRIES];
  logic             valid_q[ENTRIES];
  action_t          act_q[ENTRIES];
  logic [63:0]      packets_q[ENTRIES], bytes_q[ENTRIES];

  always_comb begin
    hit        = 1'b0;
    hit_index  = '0;
    hit_action = '0;
    for (int e = ENTRIES - 1; e >= 0; e--) begin
      if (valid_q[e] && ((key ^ key_q[e]) & mask_q[e]) == '0) begin
        hit        = 1'b1;
        hit_index  = IDX_W'(e);
        hit_action = act_q[e];
      end
    end
  end

  assign entry_packets = packets_q[entry];
  assign entry_bytes   = bytes_q[entry];

  always_ff @(posedge clk) begin
    if (rst) begin
      for (int e = 0; e < ENTRIES; e++) begin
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
        key_q[entry]     <= set_key;
        mask_q[entry]    <= set_mask;
        act_q[entry]     <= set_action;
        valid_q[entry]   <= 1'b1;
        packets_q[entry] <= '0;
        bytes_q[entry]   <= '0;
      end
      if (del) valid_q[entry] <= 1'b0;
    end
  end

endmodule

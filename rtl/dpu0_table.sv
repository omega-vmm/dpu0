// The eSwitch's flow table: ENTRIES rules, each a key and mask (dpu0_pkg)
// and an action, to forward to a vport or drop. A key looked up takes the
// action of the lowest numbered valid rule it matches where the rule's
// mask is set, or misses. Each rule counts the frames that take it and
// their bytes.
//
// Its registers (ecpf.rdl, TABLE): KEY, MASK and ACTION stage a rule, which
// a write to COMMIT puts in entry INDEX, its counters cleared; a write to
// SNAPSHOT latches entry INDEX's counters, to read whole. A rule to a vport
// past the last drops.
module dpu0_table
  import dpu0_pkg::*;
#(
    parameter int VPORTS
) (
    input  logic                  clk,
    input  logic                  rst,

    input  logic                  req,
    input  logic                  req_is_wr,
    input  logic [6:0]            addr,
    input  logic [31:0]           wr_data,
    input  logic [31:0]           wr_biten,
    output logic                  rd_ack,
    output logic [31:0]           rd_data,
    output logic                  wr_ack,

    input  logic [KEY_W-1:0]      key,
    output logic                  hit,
    output logic [IDX_W-1:0]      hit_index,
    output action_t               hit_action,

    // Frames that took a rule: count_index's, count_bytes long.
    input  logic [1:0]            count,
    input  logic [1:0][IDX_W-1:0] count_index,
    input  logic [1:0][15:0]      count_bytes
);

  localparam logic [6:0] INFO = 7'h00, INDEX = 7'h04, ACTION = 7'h08, COMMIT = 7'h0c;
  localparam logic [6:0] SNAPSHOT = 7'h10, PACKETS_LO = 7'h18, PACKETS_HI = 7'h1c;
  localparam logic [6:0] BYTES_LO = 7'h20, BYTES_HI = 7'h24, KEY = 7'h40, MASK = 7'h60;
  localparam int ACTION_VALID = 31, ACTION_DROP = 8;

  logic [KEY_W-1:0] key_q[ENTRIES], mask_q[ENTRIES];
  logic             valid_q[ENTRIES];
  action_t          act_q[ENTRIES];
  logic [63:0]      packets_q[ENTRIES], bytes_q[ENTRIES];

  // The rule staged, the entry it goes to, and the counters latched.
  logic [KEY_W-1:0] skey_q, smask_q;
  logic [31:0]      saction_q;
  logic [15:0]      index_q;
  logic [63:0]      snap_packets_q, snap_bytes_q;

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

  logic [IDX_W-1:0] entry;
  logic             in_table, commit, snapshot;
  logic [2:0]       sw;  // the DW of KEY or MASK addressed

  assign entry    = IDX_W'(index_q);
  assign in_table = index_q < 16'(ENTRIES);
  assign commit   = req && req_is_wr && addr == COMMIT && in_table;
  assign snapshot = req && req_is_wr && addr == SNAPSHOT && in_table;
  assign sw       = addr[4:2];

  function automatic logic [31:0] merge(logic [31:0] old);
    return (old & ~wr_biten) | (wr_data & wr_biten);
  endfunction

  always_ff @(posedge clk) begin
    rd_ack <= req && !req_is_wr;
    wr_ack <= req && req_is_wr;
    if (req && !req_is_wr) begin
      case (addr)
        INFO:       rd_data <= {8'd0, 8'(KEY_DWS), 16'(ENTRIES)};
        INDEX:      rd_data <= 32'(index_q);
        ACTION:     rd_data <= saction_q;
        PACKETS_LO: rd_data <= snap_packets_q[31:0];
        PACKETS_HI: rd_data <= snap_packets_q[63:32];
        BYTES_LO:   rd_data <= snap_bytes_q[31:0];
        BYTES_HI:   rd_data <= snap_bytes_q[63:32];
        default:
          rd_data <= addr >= MASK ? smask_q[32*sw+:32] : addr >= KEY ? skey_q[32*sw+:32] : '0;
      endcase
    end
  end

  always_ff @(posedge clk) begin
    if (rst) begin
      skey_q         <= '0;
      smask_q        <= '0;
      saction_q      <= '0;
      index_q        <= '0;
      snap_packets_q <= '0;
      snap_bytes_q   <= '0;
      for (int e = 0; e < ENTRIES; e++) begin
        valid_q[e]   <= 1'b0;
        packets_q[e] <= '0;
        bytes_q[e]   <= '0;
      end
    end else begin
      if (req && req_is_wr) begin
        if (addr == INDEX) index_q <= merge(32'(index_q))[15:0];
        if (addr == ACTION) saction_q <= merge(saction_q);
        if (addr >= MASK) smask_q[32*sw+:32] <= merge(smask_q[32*sw+:32]);
        else if (addr >= KEY) skey_q[32*sw+:32] <= merge(skey_q[32*sw+:32]);
      end

      for (int e = 0; e < ENTRIES; e++) begin
        logic [1:0]  n;
        logic [16:0] b;
        n = '0;
        b = '0;
        for (int i = 0; i < 2; i++) begin
          if (count[i] && count_index[i] == IDX_W'(e)) begin
            n += 2'd1;
            b += 17'(count_bytes[i]);
          end
        end
        packets_q[e] <= packets_q[e] + 64'(n);
        bytes_q[e]   <= bytes_q[e] + 64'(b);
      end

      if (commit) begin
        key_q[entry]     <= skey_q;
        mask_q[entry]    <= smask_q;
        valid_q[entry]   <= saction_q[ACTION_VALID];
        act_q[entry]     <= '{
            drop:  saction_q[ACTION_DROP] || int'(saction_q[2:0]) >= VPORTS,
            vport: saction_q[2:0]
        };
        packets_q[entry] <= '0;
        bytes_q[entry]   <= '0;
      end
      if (snapshot) begin
        snap_packets_q <= packets_q[entry];
        snap_bytes_q   <= bytes_q[entry];
      end
    end
  end

endmodule

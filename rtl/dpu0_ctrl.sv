// The eSwitch manager's controlq, framed as virtio-net's (virtio 1.4,
// 5.1.6.5): each chain a command, device-readable, then its result and ack,
// device-writable. A command, its fields little-endian:
//   0     class, CLASS_TABLE        1     command
//   2-3   entry of the flow table (dpu0_table)
// and for TABLE_SET the rule:
//   4     action, ACTION_FORWARD or ACTION_DROP
//   6-7   the vports to forward to, bit v vport v's
//   8-39  key (dpu0_pkg)            40-71 mask
// TABLE_SET puts the rule in the entry, its counters cleared; TABLE_DEL
// takes the entry's out; TABLE_READ's result is the entry's counters, its
// frames then its bytes, 8 bytes each. The ack, VIRTIO_NET_OK or
// VIRTIO_NET_ERR, is the last byte written: after the result if the
// command was carried out, alone if not, as for a class, command, entry or
// action unknown, a forward to no vport or one past the last, or a chain
// too short for the command or its result. A chain with nothing writable is used as it is.
module dpu0_ctrl
  import dpu0_pkg::*;
#(
    parameter int VPORTS,
    parameter int DATA_W
) (
    input  logic              clk,
    input  logic              rst_n,

    output logic              want,
    input  logic              chain,
    input  logic [31:0]       chain_rlen,
    input  logic [31:0]       chain_wlen,
    input  logic              op_ready,
    output logic              op_valid,
    output logic              op_write,
    output logic [31:0]       op_off,
    output logic [31:0]       op_len,
    output logic              fin,
    input  logic              op_done,
    input  logic              op_err,
    input  logic              rs_valid,
    input  logic [DATA_W-1:0] rs_data,
    output logic              ws_valid,
    input  logic              ws_ready,
    output logic [DATA_W-1:0] ws_data,

    output logic              table_set,
    output logic              table_del,
    output logic [IDX_W-1:0]  table_entry,
    output logic [KEY_W-1:0]  table_key,
    output logic [KEY_W-1:0]  table_mask,
    output action_t           table_action,
    input  logic [63:0]       table_packets,
    input  logic [63:0]       table_bytes,

    output logic              busy
);

  localparam logic [7:0] CLASS_TABLE = 8'd0;
  localparam logic [7:0] TABLE_SET = 8'd0, TABLE_DEL = 8'd1, TABLE_READ = 8'd2;
  localparam logic [7:0] ACTION_FORWARD = 8'd0, ACTION_DROP = 8'd1;
  localparam logic [7:0] VIRTIO_NET_OK = 8'd0, VIRTIO_NET_ERR = 8'd1;
  localparam int HEAD_LEN = 4, SET_LEN = 72, READ_LEN = 16;
  localparam int BEATS = (8 * SET_LEN + DATA_W - 1) / DATA_W;

  typedef enum logic [2:0] {C_IDLE, C_READ, C_DO, C_WRITE, C_FIN} state_t;

  state_t                   state_q;
  logic                     issued_q, sent_q, ok_q, result_q;
  logic [$clog2(BEATS):0]   beat_q;
  logic [BEATS*DATA_W-1:0]  cmd_q;
  logic [127:0]             counts_q;

  logic [7:0]  class_, command, action;
  logic [15:0] entry, vports;
  logic        ok, read;

  assign class_  = cmd_q[7:0];
  assign command = cmd_q[15:8];
  assign entry   = cmd_q[31:16];
  assign action  = cmd_q[39:32];
  assign vports  = cmd_q[63:48];
  assign read    = command == TABLE_READ;
  assign ok      = chain_rlen >= 32'(HEAD_LEN) && class_ == CLASS_TABLE &&
                   entry < 16'(ENTRIES) &&
                   (command == TABLE_SET && chain_rlen >= 32'(SET_LEN) &&
                    (action == ACTION_DROP ||
                     action == ACTION_FORWARD && vports != '0 && vports >> VPORTS == '0) ||
                    command == TABLE_DEL ||
                    read && chain_wlen >= 32'(READ_LEN + 1));

  assign table_set    = state_q == C_DO && ok && command == TABLE_SET;
  assign table_del    = state_q == C_DO && ok && command == TABLE_DEL;
  assign table_entry  = entry[IDX_W-1:0];
  assign table_key    = cmd_q[8*8+:KEY_W];
  assign table_mask   = cmd_q[8*40+:KEY_W];
  assign table_action = '{vports: action == ACTION_DROP ? 8'd0 : vports[7:0]};

  assign want     = state_q == C_IDLE;
  assign busy     = state_q != C_IDLE;
  assign op_valid = !issued_q && state_q inside {C_READ, C_WRITE};
  assign op_write = state_q == C_WRITE;
  assign op_off   = '0;
  assign op_len   = state_q == C_READ ? (chain_rlen < 32'(SET_LEN) ? chain_rlen : 32'(SET_LEN))
                                      : (result_q ? 32'(READ_LEN + 1) : 32'd1);
  assign fin      = state_q == C_FIN;
  assign ws_valid = state_q == C_WRITE && issued_q && !sent_q;

  always_comb begin
    ws_data = '0;
    if (result_q) ws_data[127:0] = counts_q;
    ws_data[8*(result_q ? READ_LEN : 0)+:8] = ok_q ? VIRTIO_NET_OK : VIRTIO_NET_ERR;
  end

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      state_q  <= C_IDLE;
      issued_q <= 1'b0;
    end else begin
      if (op_valid && op_ready) begin
        issued_q <= 1'b1;
        sent_q   <= 1'b0;
      end
      if (ws_valid && ws_ready) sent_q <= 1'b1;
      if (op_done) issued_q <= 1'b0;
      if (rs_valid && state_q == C_READ) begin
        cmd_q[DATA_W*beat_q+:DATA_W] <= rs_data;
        beat_q <= beat_q + 1'b1;
      end

      case (state_q)
        C_IDLE: begin
          beat_q <= '0;
          if (chain) state_q <= chain_wlen == '0 ? C_FIN : chain_rlen < 32'(HEAD_LEN) ? C_DO : C_READ;
        end
        C_READ: if (op_done) state_q <= op_err ? C_FIN : C_DO;
        C_DO: begin
          ok_q     <= ok;
          result_q <= ok && read;
          counts_q <= {table_bytes, table_packets};
          state_q  <= C_WRITE;
        end
        C_WRITE: if (op_done) state_q <= C_FIN;
        C_FIN: if (op_ready) state_q <= C_IDLE;
        default: state_q <= C_IDLE;
      endcase

      if (!chain && state_q != C_IDLE) begin
        state_q  <= C_IDLE;
        issued_q <= 1'b0;
      end
    end
  end

  logic unused;
  assign unused = ^{cmd_q, entry[15:IDX_W]};

endmodule

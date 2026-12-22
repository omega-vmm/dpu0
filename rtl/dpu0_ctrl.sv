// The eSwitch manager's controlq, framed as virtio-net's (virtio 1.4,
// 5.1.6.5): each chain a command, device-readable, then its result and ack,
// device-writable. A command, its fields little-endian:
//   0     class: CLASS_TABLE, the flow table (dpu0_table), or CLASS_CT, the
//         connection table (dpu0_ct)
//   1     command: SET, DEL or READ
//   2-3   entry, but for SET of a connection
// and for SET, a rule, 72 bytes in all:
//   4     action: ACTION_FORWARD, ACTION_DROP or ACTION_CT
//   5     ACTION_CT's chain
//   6-7   ACTION_FORWARD's vports, bit v vport v's; ACTION_CT's zone
//   8-39  key (dpu0_pkg)            40-71 mask
// or a connection, 40 bytes in all:
//   4     CONN_REPLY if its tuple is its reply's
//   6-7   zone
//   8-39  key, whose IPv4 protocol, addresses and ports are its tuple
// SET puts a rule in the entry, and a connection where the table has a place
// for it, the one it has if it is there, its counters cleared; its result is
// a connection's entry, 2 bytes. DEL takes the entry's out; READ's result is
// the entry's counters, its frames then its bytes, 8 bytes each, which are
// anything for a connection's entry never set. The ack, VIRTIO_NET_OK or VIRTIO_NET_ERR, is the last byte
// written: after the result if the command was carried out, alone if not,
// as for a class, command, entry, action or flag unknown, a forward to no
// vport or one past the last, a connection without a place, or a chain too
// short for the command or its result. A chain with nothing writable is used as it is.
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

    output cmd_t              cmd,
    input  cmd_result_t       cmd_result,

    output logic              busy
);

  localparam logic [7:0] CLASS_TABLE = 8'd0, CLASS_CT = 8'd1;
  localparam logic [7:0] SET = 8'd0, DEL = 8'd1, READ = 8'd2;
  localparam logic [7:0] ACTION_FORWARD = 8'd0, ACTION_DROP = 8'd1, ACTION_CT = 8'd2;
  localparam logic [7:0] CONN_REPLY = 8'h01;
  localparam logic [7:0] VIRTIO_NET_OK = 8'd0, VIRTIO_NET_ERR = 8'd1;
  localparam int HEAD_LEN = 4, SET_LEN = 72, CONN_LEN = 40;
  localparam int READ_LEN = 16, PLACE_LEN = 2;
  localparam int BEATS = (8 * SET_LEN + DATA_W - 1) / DATA_W;

  typedef enum logic [2:0] {C_IDLE, C_READ, C_DO, C_WRITE, C_FIN} state_t;

  state_t                   state_q;
  logic                     issued_q, sent_q, ok_q;
  // The result's length, and it.
  logic [4:0]               len_q;
  logic [$clog2(BEATS):0]   beat_q;
  logic [BEATS*DATA_W-1:0]  cmd_q;
  logic [127:0]             result_q;

  logic [7:0]  class_, command, action, flags;
  logic [15:0] entry, vports;
  logic        ct, ok, rule_ok, conn_ok, read, place;

  assign class_  = cmd_q[7:0];
  assign command = cmd_q[15:8];
  assign entry   = cmd_q[31:16];
  assign action  = cmd_q[39:32];
  assign flags   = cmd_q[39:32];
  assign vports  = cmd_q[63:48];
  assign ct      = class_ == CLASS_CT;
  assign read    = command == READ;
  assign place   = ct && command == SET;
  assign rule_ok = chain_rlen >= 32'(SET_LEN) &&
                   (action == ACTION_DROP || action == ACTION_CT ||
                    action == ACTION_FORWARD && vports != '0 && vports >> VPORTS == '0);
  assign conn_ok = chain_rlen >= 32'(CONN_LEN) && chain_wlen >= 32'(PLACE_LEN + 1) &&
                   (flags & ~CONN_REPLY) == '0;
  assign ok      = chain_rlen >= 32'(HEAD_LEN) &&
                   (class_ == CLASS_TABLE && entry < 16'(ENTRIES) ||
                    ct && (place || entry < 16'(CONNS))) &&
                   (command == SET && (ct ? conn_ok : rule_ok) ||
                    command == DEL ||
                    read && chain_wlen >= 32'(READ_LEN + 1));

  always_comb begin
    cmd        = '0;
    cmd.valid  = state_q == C_DO && ok;
    cmd.ct     = ct;
    cmd.op     = command == SET ? OP_SET : command == DEL ? OP_DEL : OP_READ;
    cmd.entry  = entry;
    cmd.key    = cmd_q[8*8+:KEY_W];
    cmd.mask   = cmd_q[8*40+:KEY_W];
    cmd.zone   = vports;
    cmd.reply  = (flags & CONN_REPLY) != '0;
    cmd.action = '{
        ct:     action == ACTION_CT,
        chain:  cmd_q[47:40],
        zone:   vports,
        vports: action == ACTION_FORWARD ? vports[7:0] : 8'd0
    };
  end

  assign want     = state_q == C_IDLE;
  assign busy     = state_q != C_IDLE;
  assign op_valid = !issued_q && state_q inside {C_READ, C_WRITE};
  assign op_write = state_q == C_WRITE;
  assign op_off   = '0;
  assign op_len   = state_q == C_READ ? (chain_rlen < 32'(SET_LEN) ? chain_rlen : 32'(SET_LEN))
                                      : 32'(len_q) + 32'd1;
  assign fin      = state_q == C_FIN;
  assign ws_valid = state_q == C_WRITE && issued_q && !sent_q;

  always_comb begin
    ws_data = '0;
    if (len_q != '0) ws_data[127:0] = result_q;
    ws_data[8*len_q+:8] = ok_q ? VIRTIO_NET_OK : VIRTIO_NET_ERR;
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
          ok_q     <= ok && cmd_result.ok;
          len_q    <= !ok || !cmd_result.ok ? 5'd0 : read ? 5'(READ_LEN) :
                      place ? 5'(PLACE_LEN) : 5'd0;
          result_q <= read ? {cmd_result.bytes, cmd_result.packets} : 128'(cmd_result.entry);
          if (!ok || cmd_result.done) state_q <= C_WRITE;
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
  assign unused = ^cmd_q;

endmodule

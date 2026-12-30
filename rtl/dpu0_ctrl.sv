// The eSwitch manager's controlq, framed as virtio-net's (virtio 1.4,
// 5.1.6.5): each chain a command, device-readable, then its result and ack,
// device-writable. A command, its fields little-endian:
//   0     class: CLASS_TABLE, the flow table (dpu0_table), or CLASS_EXACT,
//         the exact table (dpu0_exact), or CLASS_PARSER, the parser's program
//         (dpu0_parser), or CLASS_KEYSET, its keysets (dpu0_keysets), or
//         CLASS_EDIT, the edits (dpu0_edit), or CLASS_FLOWS, the exact table
//         in memory (dpu0_flows)
//   1     command: SET, DEL or READ, or CLASS_PARSER's COMMIT
//   2-3   entry, but for SET in the exact table, where it is the edit of a
//         frame that ACTION_FORWARD's entry forwards, or 0
// and for SET, a rule, 8 bytes and twice the key's KEY_LEN in all:
//   4     action: ACTION_FORWARD, ACTION_DROP, ACTION_CT, to go by its
//         connection, or ACTION_EXACT, by any entry of the exact table's
//   5     the chain of ACTION_CT and ACTION_EXACT, for the lookup after
//   6-7   and their table in the exact table, a connection's the zone; or
//         ACTION_FORWARD's vports in 6, bit v vport v's, and its edit, or 0,
//         in 5 and, the high half, 7
//   8     key (dpu0_pkg), KEY_LEN bytes, then its mask, as many
// where ACTION_EXACT has its keyset in the action's high half; or an entry of
// the exact table, 8 bytes and EXACT_LEN in all:
//   4     result: ACTION_FORWARD, ACTION_DROP, or ACTION_NEXT, to look the
//         frame up in its rule's chain
//   5     ACTION_FORWARD's vports, or ACTION_NEXT's state for that
//   6-7   table                     8     value
// or a keyset, 4 bytes and twice EXACT_LEN in all:
//   4     for each byte of a value, the key's that it is; then for each, the
//         bits of that it has, the rest zero
// or a row of the parser's program (row_t), 36 bytes in all:
//   4     ROW_DONE | ROW_SLOW | ROW_IHL
//   5     state                     6     next
//   7     advance                   8-11  value
//   12-15 mask                      16    need
//   17    the layer it is, or 0
//   18    the key's flags           19    its KEY_FLAGS2
//   20-23 sel                       24-35 four fields: src, dst and len,
//         none with a byte of the key another has
// or an edit, 48 bytes in all, but for edit 0, which is none:
//   4     EDIT_SUM, if the checksum of layer 5 is to be made up
//   8     four ops, 4 bytes each: OP_COPY | OP_ADD and in the high half the
//         layer it writes and, over that, that it copies from; dst; len, or 0
//         if it is none; and src
//   24    data
// CLASS_FLOWS has no entries. Its SET has the exact table be a cache of one in
// memory, of 1 << bytes 2-3 sets, from the address in bytes 8 to 15, a
// multiple of 4096; that is once, until the tables' reset, and the exact
// table's own commands are then refused. Its DEL has the eSwitch let go of
// the entry of a match, of the table in 6-7 and the value from byte 8, once
// what is under way with it is over: its counts are then in memory, and what
// is there from before the command is what frames after it have. And its READ
// reads a match's counts, all ones if they are not cached, but in memory.
// The parser's SET and DEL and the keysets' are of the program not in use,
// which COMMIT, 8 bytes in all, puts in use for every frame after it, and the
// other out:
//   4-7   the first header's sel
// They have no READ, nor have the edits. Else SET puts a rule in the entry, and a match where the
// exact table has a place for it, the one it has if it is there, its counters
// cleared; its result is that entry, 2 bytes. DEL takes the entry's out; READ's result is
// the entry's counters, its frames then its bytes, 8 bytes each, which are
// anything for an exact table's entry never set. The ack, VIRTIO_NET_OK or
// VIRTIO_NET_ERR, is the last byte written: after the result if the command was
// carried out, alone if not, as for a class, command, entry, action, keyset or
// flag unknown, a forward to no vport or one past the last, a byte past the
// key, a match without a place, or a chain too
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
    input  logic              table_rst,
    input  logic              flows_on,

    output logic              busy
);

  localparam logic [7:0] CLASS_TABLE = 8'd0, CLASS_EXACT = 8'd1, CLASS_PARSER = 8'd2,
                         CLASS_KEYSET = 8'd3, CLASS_EDIT = 8'd4, CLASS_FLOWS = 8'd5;
  localparam logic [7:0] SET = 8'd0, DEL = 8'd1, READ = 8'd2, COMMIT = 8'd3;
  localparam logic [3:0] ACTION_FORWARD = 4'd0, ACTION_DROP = 4'd1, ACTION_CT = 4'd2,
                         ACTION_EXACT = 4'd3, ACTION_NEXT = 4'd4;
  localparam logic [7:0] VIRTIO_NET_OK = 8'd0, VIRTIO_NET_ERR = 8'd1;
  localparam logic [7:0] ROW_DONE = 8'h01, ROW_SLOW = 8'h02, ROW_IHL = 8'h04;
  localparam int ROW_LEN = 36, COMMIT_LEN = 8;
  localparam int HEAD_LEN = 4, SET_LEN = 8 + 2 * KEY_LEN, MATCH_LEN = 8 + EXACT_LEN,
                 PICKS_LEN = 4 + 2 * EXACT_LEN, EDIT_CMD_LEN = 24 + EDIT_LEN;
  localparam int READ_LEN = 16, PLACE_LEN = 2, FLOWS_LEN = 16;
  localparam int BEATS = (8 * SET_LEN + DATA_W - 1) / DATA_W;

  typedef enum logic [2:0] {C_IDLE, C_READ, C_DO, C_WRITE, C_FIN} state_t;

  state_t                   state_q;
  logic                     issued_q, sent_q, ok_q;
  // As a command starts: that the exact table is in memory, and that one here
  // has had an entry.
  logic                     on_q, exact_q;
  // The result's length, and it.
  logic [4:0]               len_q;
  logic [$clog2(BEATS):0]   beat_q;
  logic [BEATS*DATA_W-1:0]  cmd_q;
  logic [127:0]             result_q;

  logic [7:0]  class_, command, flags, data;
  logic [3:0]  action, set;
  logic [15:0] entry, vports;
  logic        exact, parser, keyset, edit, flows, read, place;
  logic        ok, rule_ok, match_ok, row_ok, sel_ok, picks_ok, edit_ok, parser_ok, flows_ok;
  logic [15:0] rule_edit;

  assign class_  = cmd_q[7:0];
  assign command = cmd_q[15:8];
  assign entry   = cmd_q[31:16];
  assign action  = cmd_q[35:32];
  assign set     = cmd_q[39:36];
  assign data    = cmd_q[47:40];
  assign flags   = cmd_q[39:32];
  assign vports  = cmd_q[63:48];
  assign exact   = class_ == CLASS_EXACT;
  assign keyset  = class_ == CLASS_KEYSET;
  assign edit    = class_ == CLASS_EDIT;
  assign flows   = class_ == CLASS_FLOWS;
  assign parser  = class_ == CLASS_PARSER;
  assign read    = command == READ;
  assign place   = exact && command == SET;
  assign rule_ok = chain_rlen >= 32'(SET_LEN) &&
                   (action == ACTION_EXACT ? set < 4'(KEYSETS) : set == '0) &&
                   (action == ACTION_DROP || action == ACTION_CT || action == ACTION_EXACT ||
                    action == ACTION_FORWARD && b(6) != '0 && b(6) >> VPORTS == '0 &&
                    rule_edit < 16'(EDITS));
  assign rule_edit = {b(7), b(5)};
  assign match_ok = chain_rlen >= 32'(MATCH_LEN) && chain_wlen >= 32'(PLACE_LEN + 1) &&
                    set == '0 && (action == ACTION_DROP || action == ACTION_NEXT ||
                    action == ACTION_FORWARD && data != '0 && data >> VPORTS == '0) &&
                    (action == ACTION_FORWARD ? entry < 16'(EDITS) : entry == '0);

  // Byte i of the command.
  function automatic logic [7:0] b(int i);
    return cmd_q[8*i+:8];
  endfunction

  // A row, whose fields are each within the header's window and the key.
  row_t row;
  sel_t first_sel;

  always_comb begin
    row         = '0;
    row.valid   = 1'b1;
    row.done    = (flags & ROW_DONE) != '0;
    row.slow    = (flags & ROW_SLOW) != '0;
    row.ihl     = (flags & ROW_IHL) != '0;
    row.state   = b(5)[3:0];
    row.next    = b(6)[3:0];
    row.advance = b(7)[5:0];
    row.need    = b(16)[6:0];
    row.flags   = {b(19), b(18)};
    row_ok      = chain_rlen >= 32'(ROW_LEN) && (flags & ~(ROW_DONE | ROW_SLOW | ROW_IHL)) == '0 &&
                  b(5) < 8'd16 && b(6) < 8'd16 && b(7) < 8'(BEAT) && b(16) <= 8'(BEAT) &&
                  b(17) < 8'(LAYERS);
    row.mark    = b(17)[1:0];
    sel_ok      = chain_rlen >= 32'(COMMIT_LEN);
    for (int i = 0; i < 4; i++) begin
      row.value[i] = b(8 + i);
      row.mask[i]  = b(12 + i);
      row.sel[i]   = b(20 + i)[4:0];
      first_sel[i] = b(4 + i)[4:0];
      if (b(20 + i) >= 8'(PARSE_WINDOW)) row_ok = 1'b0;
      if (b(4 + i) >= 8'(PARSE_WINDOW)) sel_ok = 1'b0;
    end
    for (int i = 0; i < PARSE_FIELDS; i++) begin
      row.fields[i] = field(b(24 + 3*i)[4:0], b(25 + 3*i)[KEY_AW-1:0], b(26 + 3*i)[5:0]);
      if (b(24 + 3*i) >= 8'(PARSE_WINDOW) || b(25 + 3*i) >= 8'(KEY_LEN) ||
          b(26 + 3*i) > 8'(PARSE_WINDOW) ||
          9'(b(24 + 3*i)) + 9'(b(26 + 3*i)) > 9'(PARSE_WINDOW) ||
          9'(b(25 + 3*i)) + 9'(b(26 + 3*i)) > 9'(KEY_LEN)) row_ok = 1'b0;
    end
  end

  // A keyset, each byte of it one of the key's.
  keyset_t picks;

  always_comb begin
    picks_ok = chain_rlen >= 32'(PICKS_LEN);
    for (int i = 0; i < EXACT_LEN; i++) begin
      picks[i] = '{mask: b(4 + EXACT_LEN + i), from: b(4 + i)[KEY_AW-1:0]};
      if (b(4 + i) >= 8'(KEY_LEN)) picks_ok = 1'b0;
    end
  end

  // An edit, whose ops are within the beat and its data.
  edit_t edits;

  always_comb begin
    edits           = '0;
    edits.sum       = b(4)[0];
    edits.sum_layer = b(5)[1:0];
    edit_ok = chain_rlen >= 32'(EDIT_CMD_LEN) && b(4) < 8'd2 && b(5) < 8'(LAYERS) &&
              b(6) == '0 && b(7) == '0;
    for (int i = 0; i < EDIT_LEN; i++) edits.data[i] = b(24 + i);
    for (int o = 0; o < EDIT_OPS; o++) begin
      edits.ops[o] = '{
          valid: b(10 + 4*o) != '0,
          copy:  b(8 + 4*o)[0],
          add:   b(8 + 4*o)[1],
          layer: b(8 + 4*o)[5:4],
          from:  b(8 + 4*o)[7:6],
          dst:   b(9 + 4*o)[5:0],
          len:   b(10 + 4*o)[5:0],
          src:   b(11 + 4*o)[5:0]
      };
      if (b(8 + 4*o)[3:2] != '0 || b(9 + 4*o) >= 8'(BEAT) || b(10 + 4*o) >= 8'(BEAT) ||
          9'(b(9 + 4*o)) + 9'(b(10 + 4*o)) > 9'(BEAT) ||
          9'(b(11 + 4*o)) + 9'(b(10 + 4*o)) > (b(8 + 4*o)[0] ? 9'(BEAT) : 9'(EDIT_LEN))) begin
        edit_ok = 1'b0;
      end
    end
  end

  assign parser_ok = command == COMMIT ? sel_ok :
                     entry < 16'(PARSE_ROWS) && (command == DEL || command == SET && row_ok);
  assign flows_ok = command == SET ? chain_rlen >= 32'(FLOWS_LEN) && !on_q && !exact_q &&
                                     entry <= 16'(FLOW_SET_W) && cmd_q[8*8+:12] == '0 :
                    on_q && chain_rlen >= 32'(MATCH_LEN) &&
                    (command == DEL || read && chain_wlen >= 32'(READ_LEN + 1));
  assign ok      = chain_rlen < 32'(HEAD_LEN) ? 1'b0 : parser ? parser_ok :
                   flows ? flows_ok :
                   edit ? entry != '0 && entry < 16'(EDITS) &&
                          (command == DEL || command == SET && edit_ok) :
                   keyset ? entry < 16'(KEYSETS) &&
                            (command == DEL || command == SET && picks_ok) :
                   (class_ == CLASS_TABLE && entry < 16'(ENTRIES) ||
                    exact && !on_q && (place || entry < 16'(CONNS))) &&
                   (command == SET && (exact ? match_ok : rule_ok) ||
                    command == DEL ||
                    read && chain_wlen >= 32'(READ_LEN + 1));

  always_comb begin
    cmd        = '0;
    cmd.valid  = state_q == C_DO && ok;
    cmd.exact  = exact || flows;
    cmd.flows  = flows;
    cmd.base   = cmd_q[8*8+:64];
    cmd.log2   = entry[4:0];
    cmd.parser = parser || keyset || edit;
    cmd.edit   = edit;
    cmd.edits  = edits;
    cmd.keyset = keyset;
    cmd.picks  = picks;
    cmd.row    = row;
    cmd.sel    = first_sel;
    cmd.op     = command == SET ? OP_SET : command == DEL ? OP_DEL :
                 command == COMMIT ? OP_COMMIT : OP_READ;
    cmd.entry  = entry;
    cmd.key    = cmd_q[8*8+:KEY_W];
    cmd.mask   = cmd_q[8*(8+KEY_LEN)+:KEY_W];
    cmd.match  = '{number: vports, value: cmd_q[8*8+:8*EXACT_LEN]};
    cmd.result = '{
        on:   action == ACTION_NEXT,
        data: action == ACTION_DROP ? 8'd0 : data,
        edit: entry[EDIT_W-1:0]
    };
    cmd.action = '{
        exact:  action == ACTION_CT || action == ACTION_EXACT,
        ct:     action == ACTION_CT,
        keyset: action == ACTION_EXACT ? set[KEYSET_W-1:0] : KEYSET_CT,
        chain:  data,
        number: vports,
        vports: action == ACTION_FORWARD ? b(6) : 8'd0,
        edit:   rule_edit[EDIT_W-1:0]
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
    if (state_q != C_DO) on_q <= flows_on;
    if (table_rst) exact_q <= 1'b0;
    else if (cmd.valid && exact && command == SET) exact_q <= 1'b1;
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

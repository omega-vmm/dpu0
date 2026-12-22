// The eSwitch's classifier: where each frame goes. It takes a frame a cycle,
// and has its destinations STAGES cycles after, whatever they are, so that
// frames leave in the order they came.
//
// A frame from the uplink or the host is parsed (dpu0_parser) and its key
// looked up in the flow table (dpu0_table): a rule forwards it to a set of
// vports, or drops it, and a miss goes to the CPU port. A ct rule's frame
// goes by its connection: that is looked up in the connection table
// (dpu0_ct), and then the frame again, in the rule's chain with the
// connection's state. One whose connection is not there, a TCP segment
// conntrack must see (tcp_ctl), or one whose rule there is ct again, goes to
// the CPU port. A packet-out goes to its vport, or nowhere.
//
// By stage, S_* what is known in it:
//   S_IN     the frame                S_KEY    its key, PARSE_STEPS steps after
//   S_RULE   its rule                 S_CONN   its connection
//   S_AGAIN  its rule after that      S_DEST   its destinations
// Each rule and connection counts, in S_AGAIN, the frames that took it.
//
// A command (cmd_t) goes through as a frame does, in a cycle of its own, one
// at a time, and so comes between those before it and those after. It
// writes the parser's program in S_IN, the flow table in S_KEY, and the
// connection table in S_CONN, where the place of a connection to set is known, and reads or clears the counters in
// S_AGAIN. A reset of the tables drops it.
module dpu0_classify
  import dpu0_pkg::*;
#(
    parameter int VPORTS,
    localparam int STAGES = CLASS_STAGES
) (
    input  logic                         clk,
    input  logic                         rst_n,

    // A frame, its first beat, and if it is a packet-out, whether it is to
    // be dropped; none is taken in a cycle that `take` is low.
    output logic                         take,
    input  logic                         valid,
    input  desc_t                        desc,
    input  logic [511:0]                 head,
    input  logic                         packet_out,
    input  logic                         drop,

    // Its destinations: vport v in bit v, and the CPU port in bit VPORTS.
    output logic                         dest_valid,
    output desc_t                        dest_desc,
    output logic [VPORTS:0]              dest,

    input  logic                         table_rst,
    input  cmd_t                         cmd,
    output cmd_result_t                  cmd_result,

    // The frames in each stage, and their slots.
    output logic [STAGES-1:0]             holds,
    output logic [STAGES-1:0][SLOT_W-1:0] slots,

    output logic                         busy
);

  localparam int S_IN = 0, S_KEY = S_IN + PARSE_CYCLES * PARSE_STEPS, S_RULE = S_KEY + 2,
                 S_CONN = S_RULE + 4, S_AGAIN = S_CONN + 2, S_DEST = S_AGAIN + 1;
  // A command's counters are read, then those that are its taken, and then
  // their sums known, each half in a cycle.
  localparam int S_COUNTS = S_AGAIN + 4, S_DONE = S_COUNTS + 3;

  if (S_DEST + 1 != STAGES) begin : g_check
    $error("dpu0_pkg's CLASS_STAGES is %0d, not %0d", STAGES, S_DEST + 1);
  end

  // What goes along with a frame: from S_IN, from S_KEY, from S_RULE and
  // from S_CONN.
  typedef struct packed {
    desc_t desc;
    logic  packet_out;
    logic  drop;
  } frame_t;

  typedef struct packed {
    logic [KEY_W-1:0] key;
    logic             tcp_ctl;
  } key_t;

  typedef struct packed {
    logic             hit;
    logic [IDX_W-1:0] index;
    action_t          action;
  } rule_t;

  typedef struct packed {
    logic              hit;
    logic              room;
    logic [CONN_W-1:0] place;
  } found_t;

  logic [S_DEST:0] valid_q;
  logic [S_DONE:0] cmd_q;
  frame_t          frame_q[S_DEST+1];
  logic [511:0]    head_q;
  key_t            key_q  [S_KEY+1:S_CONN];
  key_t            parsed;
  rule_t           rule_q [S_RULE+1:S_AGAIN];
  found_t          found_q[S_CONN+1:S_AGAIN];

  // The command under way, from when it goes in until its result.
  cmd_t c_q;
  logic c_busy_q, start, ready;

  assign start = cmd.valid && !c_busy_q && ready;
  assign take  = !start;

  // S_IN to S_KEY.
  dpu0_parser u_parser (
      .clk,
      .rst    (table_rst),
      .commit (start && cmd.parser && cmd.op == OP_COMMIT),
      .sel    (cmd.sel),
      .set    (cmd_q[S_IN] && c_q.parser && c_q.op == OP_SET),
      .del    (cmd_q[S_IN] && c_q.parser && c_q.op == OP_DEL),
      .entry  (c_q.entry[$clog2(PARSE_ROWS)-1:0]),
      .row    (c_q.row),
      .head   (head_q),
      .len    (frame_q[S_IN].desc.len),
      .vport  (frame_q[S_KEY].desc.vport),
      .key    (parsed.key),
      .tcp_ctl(parsed.tcp_ctl)
  );

  // S_KEY to S_RULE, and S_CONN to S_AGAIN.
  logic [KEY_W-1:0] keys[2];
  logic             hits[2];
  logic [IDX_W-1:0] indexes[2];
  action_t          actions[2];
  rule_t            rule, again;
  logic             ct_hit, ct_reply, ct_room;
  logic [CONN_W-1:0] ct_place;

  assign keys[0] = parsed.key;
  always_comb begin
    keys[1] = key_q[S_CONN].key;
    keys[1][8*KEY_CHAIN+:8] = rule_q[S_CONN].action.chain;
    keys[1][8*KEY_CT+:8]    = CT_TRK | CT_EST | (ct_reply ? CT_RPL : 8'h00);
  end

  dpu0_table #(
      .LOOKUPS(2)
  ) u_table (
      .clk,
      .rst       (table_rst),
      .set       (cmd_q[S_KEY] && !c_q.ct && !c_q.parser && c_q.op == OP_SET),
      .del       (cmd_q[S_KEY] && !c_q.ct && !c_q.parser && c_q.op == OP_DEL),
      .cmd       (c_q),
      .key       (keys),
      .hit       (hits),
      .hit_index (indexes),
      .hit_action(actions)
  );

  assign rule  = '{hit: hits[0], index: indexes[0], action: actions[0]};
  assign again = '{hit: hits[1], index: indexes[1], action: actions[1]};

  // S_RULE to S_CONN: a frame's connection, or that of a command.
  conn_t             conn, c_conn;
  found_t            found;
  logic              c_set_conn, c_del_conn;
  logic [CONN_W-1:0] c_place;

  logic [KEY_W-1:0] ck;

  assign c_conn = '{
      zone:  c_q.zone,
      proto: c_q.key[8*KEY_IP_PROTO+:8],
      tuple: c_q.key[8*KEY_IP_SRC+:96]
  };
  assign ck     = key_q[S_RULE].key;
  assign conn   = cmd_q[S_RULE] ? c_conn : '{
      zone:  rule.action.zone,
      proto: ck[8*KEY_IP_PROTO+:8],
      tuple: ck[8*KEY_IP_SRC+:96]
  };

  assign c_set_conn = cmd_q[S_CONN] && c_q.ct && c_q.op == OP_SET && ct_room;
  assign c_del_conn = cmd_q[S_CONN] && c_q.ct && c_q.op == OP_DEL;
  assign c_place    = c_q.op == OP_SET ? ct_place : c_q.entry[CONN_W-1:0];

  dpu0_ct u_ct (
      .clk,
      .rst      (table_rst),
      .ready,
      .conn,
      .hit      (ct_hit),
      .hit_reply(ct_reply),
      .room     (ct_room),
      .place    (ct_place),
      .set      (c_set_conn),
      .del      (c_del_conn),
      .entry    (c_place),
      .set_conn (c_conn),
      .set_reply(c_q.reply)
  );

  // A frame hits a connection if it is a ct rule's, has one, and may go by
  // it.
  always_comb begin
    found.hit = valid_q[S_CONN] && !frame_q[S_CONN].packet_out && rule_q[S_CONN].hit &&
                rule_q[S_CONN].action.ct && ct_hit && !key_q[S_CONN].tcp_ctl &&
                (key_q[S_CONN].key[8*KEY_FLAGS+:8] & KEY_L4) != '0;
    found.room  = ct_room;
    found.place = cmd_q[S_CONN] ? c_place : ct_place;
  end

  // S_AGAIN to S_DEST.
  frame_t          f;
  rule_t           first;
  found_t          went;
  logic [VPORTS:0] to;

  assign f     = frame_q[S_AGAIN];
  assign first = rule_q[S_AGAIN];
  assign went  = found_q[S_AGAIN];

  always_comb begin
    to = '0;
    if (f.packet_out) begin
      for (int v = 0; v < VPORTS; v++) to[v] = !f.drop && f.desc.vport == 3'(v);
    end else if (first.hit && !first.action.ct) begin
      to[VPORTS-1:0] = first.action.vports[VPORTS-1:0];
    end else if (went.hit && again.hit && !again.action.ct) begin
      to[VPORTS-1:0] = again.action.vports[VPORTS-1:0];
    end else begin
      to[VPORTS] = 1'b1;
    end
  end

  assign dest_valid = valid_q[S_DEST];
  assign dest_desc  = frame_q[S_DEST].desc;

  // The counters: those of the rules that frames took first, of those they
  // took after their connections, and of the connections. A rule's are in
  // the first two, and its counts their sums. Until the tables are ready,
  // the rules' are cleared.
  logic             c_rule, c_conn_now, c_clear, looked_up;
  logic [IDX_W-1:0] wipe_q;
  logic [15:0]      bytes;
  logic [63:0]      packets[3], totals[3];

  assign bytes      = 16'(f.desc.len);
  assign looked_up  = valid_q[S_AGAIN] && !f.packet_out;
  assign c_rule     = cmd_q[S_AGAIN] && !c_q.ct && !c_q.parser;
  assign c_conn_now = cmd_q[S_AGAIN] && c_q.ct;
  assign c_clear    = c_q.op == OP_SET;

  function automatic logic [IDX_W-1:0] rule_index(logic [IDX_W-1:0] index);
    return !ready ? wipe_q : c_rule ? c_q.entry[IDX_W-1:0] : index;
  endfunction

  dpu0_counters #(
      .ENTRIES(ENTRIES)
  ) u_first (
      .clk,
      .rst_n,
      .en     (!ready || c_rule || looked_up && first.hit),
      .clear  (!ready || c_rule && c_clear),
      .count  (ready && !c_rule),
      .index  (rule_index(first.index)),
      .bytes,
      .packets(packets[0]),
      .total  (totals[0])
  );

  dpu0_counters #(
      .ENTRIES(ENTRIES)
  ) u_again (
      .clk,
      .rst_n,
      .en     (!ready || c_rule || went.hit && again.hit),
      .clear  (!ready || c_rule && c_clear),
      .count  (ready && !c_rule),
      .index  (rule_index(again.index)),
      .bytes,
      .packets(packets[1]),
      .total  (totals[1])
  );

  dpu0_counters #(
      .ENTRIES(CONNS)
  ) u_conns (
      .clk,
      .rst_n,
      .en     (c_conn_now && (went.room || !c_clear) || went.hit),
      .clear  (c_conn_now && c_clear),
      .count  (!c_conn_now),
      .index  (went.place),
      .bytes,
      .packets(packets[2]),
      .total  (totals[2])
  );

  // The sum of a rule's two counts, or a connection's one: its low half, and
  // the high halves to add to its carry.
  typedef struct packed {
    logic [31:0] a;
    logic [31:0] b;
    logic [32:0] low;
  } sum_t;

  // The two to add.
  typedef struct packed {
    logic [63:0] a;
    logic [63:0] b;
  } pair_t;

  pair_t two_packets_q, two_bytes_q;
  sum_t  sum_packets_q, sum_bytes_q;

  function automatic pair_t taken(logic [63:0] counts[3]);
    return '{a: c_q.ct ? counts[2] : counts[0], b: c_q.ct ? 64'd0 : counts[1]};
  endfunction

  function automatic sum_t halves(pair_t p);
    return '{a: p.a[63:32], b: p.b[63:32], low: 33'(p.a[31:0]) + 33'(p.b[31:0])};
  endfunction

  function automatic logic [63:0] joined(sum_t s);
    return {s.a + s.b + 32'(s.low[32]), s.low[31:0]};
  endfunction

  always_ff @(posedge clk) begin
    head_q           <= head;
    frame_q[S_IN]    <= '{desc: desc, packet_out: packet_out, drop: drop};
    key_q[S_KEY+1]   <= parsed;
    rule_q[S_RULE+1] <= rule;
    found_q[S_CONN+1] <= found;
    dest             <= to;
    for (int s = 1; s <= S_DEST; s++) frame_q[s] <= frame_q[s-1];
    for (int s = S_KEY + 2; s <= S_CONN; s++) key_q[s] <= key_q[s-1];
    for (int s = S_RULE + 2; s <= S_AGAIN; s++) rule_q[s] <= rule_q[s-1];
    for (int s = S_CONN + 2; s <= S_AGAIN; s++) found_q[s] <= found_q[s-1];
    wipe_q <= wipe_q + 1'b1;

    if (start) c_q <= cmd;
    // Of a connection set, whether it was, and where.
    if (cmd_q[S_AGAIN]) begin
      cmd_result.ok    <= !c_q.ct || !c_clear || went.room;
      cmd_result.entry <= 16'(went.place);
    end
    two_packets_q      <= taken(packets);
    two_bytes_q        <= taken(totals);
    sum_packets_q      <= halves(two_packets_q);
    sum_bytes_q        <= halves(two_bytes_q);
    cmd_result.packets <= joined(sum_packets_q);
    cmd_result.bytes   <= joined(sum_bytes_q);

    if (!rst_n) valid_q <= '0;
    else valid_q <= {valid_q[S_DEST-1:0], valid && take};
    if (table_rst) begin
      cmd_q    <= '0;
      c_busy_q <= 1'b0;
    end else begin
      cmd_q <= {cmd_q[S_DONE-1:0], start};
      if (start) c_busy_q <= 1'b1;
      else if (cmd_q[S_DONE]) c_busy_q <= 1'b0;
    end
  end

  assign cmd_result.done = cmd_q[S_DONE];

  for (genvar s = 0; s < STAGES; s++) begin : g_slots
    assign holds[s] = valid_q[s];
    assign slots[s] = frame_q[s].desc.slot;
  end

`ifndef SYNTHESIS
  always_ff @(posedge clk) begin
    if (rst_n) begin
      assert ((STAGES'(cmd_q) & valid_q) == '0) else $error("a command in a frame's stage");
      assert (!start || !valid || !take) else $error("a frame and a command taken at once");
    end
  end
`endif

  assign busy = valid_q != '0 || c_busy_q || !ready && !table_rst;

  logic unused;
  assign unused = ^{first.action, again.action, c_q.valid, c_q.sel, ck};

endmodule

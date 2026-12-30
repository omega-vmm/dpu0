// The eSwitch's classifier: where each frame goes. It takes a frame a cycle,
// and has its destinations STAGES cycles after, whatever they are, so that
// frames leave in the order they came.
//
// A frame from the uplink or the host is parsed (dpu0_parser) and its key
// looked up in the flow table (dpu0_table): a rule forwards it to a set of
// vports, or drops it, and a miss goes to the CPU port. An exact rule has it
// looked up in the exact table (dpu0_exact), by the bytes of its key that the
// rule's keyset picks (dpu0_keysets). What is there forwards or drops it, or
// has it looked up again in the flow table, in the rule's chain with a state
// of the entry's; and a miss there, in that chain with none. A ct rule is one
// whose entries are connections: a frame whose connection is not there, or a
// TCP segment conntrack must see (tcp_ctl), goes to the CPU port. So does one
// whose second rule is exact again. A packet-out goes to its vport, or
// nowhere. One that a rule or an entry forwards has its headers edited
// (dpu0_edit) as that says, over its first beat in the packet buffer, by the
// time it has its destinations.
//
// With the exact table in memory (dpu0_flows), a frame whose entry is not
// cached, or whose match may be that of one that waits, leaves the classifier
// in S_AGAIN, parked, and counts nothing. It comes back, with what it waited
// for, and puts its entry in the cache in S_CONN.
//
// By stage, S_* what is known in it:
//   S_IN     the frame                S_KEY    its key, PARSE_STEPS steps after
//   S_RULE   its rule                 S_PICK   its match in the exact table
//   S_CONN   its entry there          S_AGAIN  its rule after that
//   S_DEST   its destinations
// Each rule and entry counts, in S_AGAIN, the frames that took it.
//
// A command (cmd_t) goes through as a frame does, in a cycle of its own, one
// at a time, and so comes between those before it and those after. It
// writes the parser's program and keysets in S_IN, the flow table in S_KEY,
// and the exact table in S_CONN, where the place of a match to set is known,
// and an edit, or reads or clears the counters, in S_AGAIN. A reset of the
// tables drops it.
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
    // One that was parked comes back, for all that it is to be taken as.
    input  logic                         back,
    input  logic [PARK_W-1:0]            back_park,

    // Its first beat, if it is edited, to write over that in the buffer, the
    // cycle before its destinations.
    output logic                         edit_wr,
    output logic [SLOT_W-1:0]            edit_slot,
    output logic [511:0]                 edit_data,

    // Its destinations: vport v in bit v, and the CPU port in bit VPORTS.
    output logic                         dest_valid,
    output desc_t                        dest_desc,
    output logic [VPORTS:0]              dest,

    input  logic                         table_rst,
    input  cmd_t                         cmd,
    output cmd_result_t                  cmd_result,

    // dpu0_flows's.
    output flows_in_t                    flows_in,
    input  flows_out_t                   flows_out,

    // The frames in each stage, and their slots.
    output logic [STAGES-1:0]             holds,
    output logic [STAGES-1:0][SLOT_W-1:0] slots,

    output logic                         busy
);

  localparam int S_IN = 0, S_KEY = S_IN + PARSE_CYCLES * PARSE_STEPS, S_RULE = S_KEY + 2,
                 S_PICK = S_RULE + 2, S_CONN = S_PICK + 4, S_AGAIN = S_CONN + 2, S_DEST = S_AGAIN + EDIT_STAGES + 1;
  // A command's counters are read, then those that are its taken, and then
  // their sums known, each half in a cycle.
  localparam int S_COUNTS = S_AGAIN + 6, S_DONE = S_COUNTS + 3;

  if (S_DEST + 1 != STAGES) begin : g_check
    $error("dpu0_pkg's CLASS_STAGES is %0d, not %0d", STAGES, S_DEST + 1);
  end

  // What goes along with a frame: from S_IN, from S_KEY, from S_RULE and
  // from S_CONN.
  typedef struct packed {
    desc_t desc;
    logic  packet_out;
    logic  drop;
    logic  back;
    logic [PARK_W-1:0] park;
  } frame_t;

  typedef struct packed {
    logic [KEY_W-1:0] key;
    logic             tcp_ctl;
    logic             prog;
  } key_t;

  typedef struct packed {
    logic             hit;
    logic [IDX_W-1:0] index;
    action_t          action;
  } rule_t;

  // Of its entry in the exact table: whether it took one, and if that or a
  // miss has it looked up again; else, where it goes.
  typedef struct packed {
    logic              hit;
    logic              on;
    logic [7:0]        vports;
    logic [EDIT_W-1:0] edit;
    logic              room;
    logic [CONN_W-1:0] place;
    logic              ask;    // it goes by its entry, or there being none
    logic              stale;  // which is no more what it was
    logic              fill;   // it has put it in the cache
    logic              unsure;
  } found_t;

  logic [S_DEST:0] valid_q;
  logic [S_DONE:0] cmd_q;
  frame_t          frame_q[S_DEST+1];
  logic [511:0]    head_q;
  key_t            key_q  [S_KEY+1:S_CONN];
  key_t            parsed;
  layers_t         layers;
  rule_t           rule_q [S_RULE+1:S_AGAIN];
  found_t          found_q[S_CONN+1:S_AGAIN];
  layers_t         layers_q[S_KEY+1:S_AGAIN];

  // The command under way, from when it goes in until its result.
  cmd_t c_q;
  logic c_busy_q, cached_q, start, ready;

  // One of what is in memory waits there first.
  assign start = cmd.valid && !c_busy_q && ready &&
                 (!cmd.flows || cmd.op == OP_READ || flows_out.waited);
  assign take  = !start;

  // S_IN to S_KEY.
  dpu0_parser u_parser (
      .clk,
      .rst    (table_rst),
      .commit (start && cmd.parser && cmd.op == OP_COMMIT),
      .sel    (cmd.sel),
      .set    (cmd_q[S_IN] && c_q.parser && !c_q.keyset && !c_q.edit && c_q.op == OP_SET),
      .del    (cmd_q[S_IN] && c_q.parser && !c_q.keyset && !c_q.edit && c_q.op == OP_DEL),
      .entry  (c_q.entry[$clog2(PARSE_ROWS)-1:0]),
      .row    (c_q.row),
      .head   (head_q),
      .len    (frame_q[S_IN].desc.len),
      .vport  (frame_q[S_KEY].desc.vport),
      .key    (parsed.key),
      .tcp_ctl(parsed.tcp_ctl),
      .prog   (parsed.prog),
      .layers (layers)
  );

  // S_KEY to S_RULE, and S_CONN to S_AGAIN.
  logic [KEY_W-1:0] keys[2];
  logic             hits[2];
  logic [IDX_W-1:0] indexes[2];
  action_t          actions[2];
  rule_t            rule, again;
  logic [CONN_W-1:0] exact_place;
  logic             exact_hit, exact_room;
  result_t          exact_result;
  result_t          got;  // that of its entry, there or put there now

  assign keys[0] = parsed.key;
  always_comb begin
    keys[1] = key_q[S_CONN].key;
    keys[1][8*KEY_CHAIN+:8] = rule_q[S_CONN].action.chain;
    keys[1][8*KEY_CT+:8]    = got.data;
  end

  dpu0_table #(
      .LOOKUPS(2)
  ) u_table (
      .clk,
      .rst       (table_rst),
      .set       (cmd_q[S_KEY] && !c_q.exact && !c_q.parser && c_q.op == OP_SET),
      .del       (cmd_q[S_KEY] && !c_q.exact && !c_q.parser && c_q.op == OP_DEL),
      .cmd       (c_q),
      .key       (keys),
      .hit       (hits),
      .hit_index (indexes),
      .hit_action(actions)
  );

  assign rule  = '{hit: hits[0], index: indexes[0], action: actions[0]};
  assign again = '{hit: hits[1], index: indexes[1], action: actions[1]};

  // S_RULE to S_PICK.
  logic [EXACT_LEN-1:0][7:0] value;

  dpu0_keysets u_keysets (
      .clk,
      .rst   (table_rst),
      .commit(start && cmd.parser && cmd.op == OP_COMMIT),
      .set   (cmd_q[S_IN] && c_q.keyset && c_q.op == OP_SET),
      .del   (cmd_q[S_IN] && c_q.keyset && c_q.op == OP_DEL),
      .entry (c_q.entry[KEYSET_W-1:0]),
      .picks (c_q.picks),
      .prog  (key_q[S_RULE].prog),
      .keyset(rule.action.keyset),
      .key   (key_q[S_RULE].key),
      .value
  );

  // S_PICK to S_CONN: a frame's entry in the exact table, or a command's.
  exact_t            match;
  found_t            found;
  logic              c_set, c_del;
  logic [CONN_W-1:0] c_place;

  assign match   = cmd_q[S_PICK] ? c_q.match
                                 : '{number: rule_q[S_PICK].action.number, value: value};
  assign c_set   = cmd_q[S_CONN] && c_q.exact && !c_q.flows && c_q.op == OP_SET && exact_room;
  assign c_del   = cmd_q[S_CONN] && c_q.exact && c_q.op == OP_DEL && (!c_q.flows || exact_hit);
  assign c_place = c_q.op == OP_SET || c_q.flows ? exact_place : c_q.entry[CONN_W-1:0];

  // Whether a frame's rule is exact, and if it is for its connection, whether
  // it may go by one.
  logic exact, may;

  // A frame that is back puts its entry in the cache, in place of another's
  // if there is no room. Those after it that were looked up before are not to
  // have that, or to be counted there: the last places written to.
  answer_t                      answer;
  exact_t                       match_q[S_PICK+1:S_CONN];
  home_t                        exact_home;
  logic                         back_now, fill, changed;
  logic [1:0]                   victim_q;
  logic [2:0]                   written_q;
  logic [2:0][CONN_W-1:0]       written_at_q;

  assign answer   = flows_out.answer;
  assign back_now = valid_q[S_CONN] && frame_q[S_CONN].back;
  assign fill     = back_now && exact && may && !exact_hit && answer.found && flows_out.on;

  always_comb begin
    changed = 1'b0;
    for (int i = 0; i < 3; i++) if (written_q[i] && written_at_q[i] == exact_place) changed = 1'b1;
  end

  always_ff @(posedge clk) begin
    match_q[S_PICK+1] <= match;
    for (int s = S_PICK + 2; s <= S_CONN; s++) match_q[s] <= match_q[s-1];
    victim_q     <= victim_q + 1'b1;
    written_q    <= rst_n ? {written_q[1:0], fill || c_del && c_q.flows} : '0;
    written_at_q <= {written_at_q[1:0], exact_place};
    if (!rst_n) victim_q <= '0;
  end

  dpu0_exact u_exact (
      .clk,
      .rst       (table_rst),
      .ready,
      .match,
      .hit       (exact_hit),
      .hit_result(exact_result),
      .room      (exact_room),
      .place     (exact_place),
      .home      (exact_home),
      .victim    (victim_q),
      .set       (c_set || fill),
      .del       (c_del),
      .entry     (fill ? exact_place : c_place),
      .set_match (fill ? match_q[S_CONN] : c_q.match),
      .set_result(fill ? answer.result : c_q.result),
      .set_home  (fill ? answer.home : '0)
  );

  always_comb begin
    exact = valid_q[S_CONN] && !frame_q[S_CONN].packet_out && rule_q[S_CONN].hit &&
            rule_q[S_CONN].action.exact;
    may   = !rule_q[S_CONN].action.ct || !key_q[S_CONN].tcp_ctl &&
            (key_q[S_CONN].key[8*KEY_FLAGS+:8] & KEY_L4) != '0;
    got          = fill ? answer.result : exact_result;
    found.hit    = exact && may && (exact_hit || fill);
    found.on     = exact && (exact_hit || fill ? may && got.on : !rule_q[S_CONN].action.ct);
    found.vports = got.data;
    found.edit   = got.edit;
    found.room   = cmd_q[S_CONN] && c_q.flows ? exact_hit : exact_room;
    found.place  = cmd_q[S_CONN] ? c_place : exact_place;
    found.ask    = exact && may;
    found.stale  = !exact_hit || changed;
    found.fill   = fill;
    found.unsure = back_now && exact && may && !exact_hit && answer.unsure;
  end

  // S_AGAIN to S_DEST.
  frame_t          f;
  rule_t           first;
  found_t          went;
  logic [VPORTS:0] to;
  logic [EDIT_W-1:0] edit;
  logic [511:0]      kept_head;

  assign f     = frame_q[S_AGAIN];
  assign first = rule_q[S_AGAIN];
  assign went  = found_q[S_AGAIN];

  // That a command is past where frames gone back after it are to find what
  // it did.
  logic cmd_past_q;

  // One to park, or for which there is no place.
  logic waits, parks, lost, here;

  assign waits = valid_q[S_AGAIN] && !f.back && flows_out.on && went.ask &&
                 (went.stale || flows_out.guarded);
  assign parks = waits && !flows_out.full;
  assign lost  = waits && flows_out.full;
  assign here  = valid_q[S_AGAIN] && !parks && !lost;

  logic [S_AGAIN+6:S_CONN+1] evict_q;
  answer_t                   from_q[S_CONN+1:S_AGAIN];
  logic [63:0]               old_packets, old_bytes;

  always_ff @(posedge clk) begin
    evict_q          <= rst_n ? {evict_q[S_AGAIN+5:S_CONN+1], flows_in.evict} : '0;
    from_q[S_CONN+1] <= answer;
    for (int s = S_CONN + 2; s <= S_AGAIN; s++) from_q[s] <= from_q[s-1];
  end

  // A match's part is of the set it is in, so that an entry let go of for
  // another is of its part.
  function automatic logic [GUARD_W-1:0] part(logic [CONN_W-1:0] place);
    return GUARD_W'(place >> $clog2(EXACT_WAYS));
  endfunction

  always_comb begin
    flows_in              = '0;
    flows_in.set          = start && cmd.flows && cmd.op == OP_SET;
    flows_in.base         = cmd.base;
    flows_in.log2         = cmd.log2;
    flows_in.keep         = valid_q[S_PICK];
    flows_in.keep_slot    = frame_q[S_PICK].desc.slot;
    flows_in.keep_match   = match;
    flows_in.ask_park     = frame_q[S_PICK].park;
    flows_in.guard        = part(found_q[S_CONN+1].place);
    flows_in.park         = waits;
    flows_in.park_need    = went.stale;
    flows_in.park_desc    = f.desc;
    flows_in.park_guard   = part(went.place);
    flows_in.park_head    = kept_head;
    flows_in.done         = back_now;
    flows_in.done_park    = frame_q[S_CONN].park;
    flows_in.gone         = valid_q[S_AGAIN] && f.back;
    flows_in.gone_park    = f.park;
    flows_in.evict        = fill && !exact_room || c_del && c_q.flows;
    flows_in.evict_home   = exact_home;
    flows_in.evict_guard  = part(exact_place);
    flows_in.counts_valid = evict_q[S_AGAIN+6];
    flows_in.packets      = old_packets;
    flows_in.bytes        = old_bytes;
    flows_in.wait_        = cmd.valid && cmd.flows && !c_busy_q && ready;
    flows_in.wait_all     = cmd.op == OP_SET;
    flows_in.hold         = c_busy_q && c_q.flows && c_q.op == OP_DEL && !cmd_past_q;
    flows_in.settle       = cmd_q[S_DONE] && c_q.flows;
  end

  always_ff @(posedge clk) begin
    if (start) cmd_past_q <= 1'b0;
    else if (cmd_q[S_AGAIN+2]) cmd_past_q <= 1'b1;
  end

  always_comb begin
    to   = '0;
    edit = '0;
    if (lost) begin
      to = '0;
    end else if (f.packet_out) begin
      for (int v = 0; v < VPORTS; v++) to[v] = !f.drop && f.desc.vport == 3'(v);
    end else if (first.hit && !first.action.exact) begin
      to[VPORTS-1:0] = first.action.vports[VPORTS-1:0];
      edit           = first.action.edit;
    end else if (went.unsure) begin
      to[VPORTS] = 1'b1;
    end else if (went.hit && !went.on) begin
      to[VPORTS-1:0] = went.vports[VPORTS-1:0];
      edit           = went.edit;
    end else if (went.on && again.hit && !again.action.exact) begin
      to[VPORTS-1:0] = again.action.vports[VPORTS-1:0];
      edit           = again.action.edit;
    end else begin
      to[VPORTS] = 1'b1;
    end
  end

  logic [S_DEST:S_AGAIN+1][VPORTS:0] to_q;

  dpu0_edit u_edit (
      .clk,
      .rst_n,
      .set      (cmd_q[S_AGAIN] && c_q.edit && c_q.op == OP_SET),
      .del      (cmd_q[S_AGAIN] && c_q.edit && c_q.op == OP_DEL),
      .entry    (c_q.entry[EDIT_W-1:0]),
      .set_edit (c_q.edits),
      .keep     (valid_q[S_IN]),
      .keep_slot(frame_q[S_IN].desc.slot),
      .head     (head_q),
      .go       (here),
      .go_edit  (edit),
      .go_slot  (f.desc.slot),
      .go_layers(layers_q[S_AGAIN]),
      .went_head(kept_head),
      .wr       (edit_wr),
      .wr_slot  (edit_slot),
      .wr_data  (edit_data)
  );

  assign dest       = to_q[S_DEST];
  assign dest_valid = valid_q[S_DEST];
  assign dest_desc  = frame_q[S_DEST].desc;

  // The counters: those of the rules that frames took first, of those they
  // took after the exact table, and of its entries. A rule's are in
  // the first two, and its counts their sums. Until the tables are ready,
  // the rules' are cleared.
  logic             c_rule, c_exact, c_clear, looked_up;
  logic [IDX_W-1:0] wipe_q;
  logic [15:0]      bytes;
  logic [63:0]      packets[3], totals[3];

  assign bytes      = 16'(f.desc.len);
  assign looked_up  = here && !f.packet_out;
  assign c_rule     = cmd_q[S_AGAIN] && !c_q.exact && !c_q.parser;
  assign c_exact = cmd_q[S_AGAIN] && c_q.exact;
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
      .from_packets('0),
      .from_total  ('0),
      .packets(packets[0]),
      .total  (totals[0]),
      /* verilator lint_off PINCONNECTEMPTY */
      .old_packets(),
      .old_total  ()
      /* verilator lint_on PINCONNECTEMPTY */
  );

  dpu0_counters #(
      .ENTRIES(ENTRIES)
  ) u_again (
      .clk,
      .rst_n,
      .en     (!ready || c_rule || here && went.on && !went.unsure && again.hit),
      .clear  (!ready || c_rule && c_clear),
      .count  (ready && !c_rule),
      .index  (rule_index(again.index)),
      .bytes,
      .from_packets('0),
      .from_total  ('0),
      .packets(packets[1]),
      .total  (totals[1]),
      /* verilator lint_off PINCONNECTEMPTY */
      .old_packets(),
      .old_total  ()
      /* verilator lint_on PINCONNECTEMPTY */
  );

  dpu0_counters #(
      .ENTRIES(CONNS)
  ) u_conns (
      .clk,
      .rst_n,
      .en     (c_exact && (went.room || !c_clear && !c_q.flows) || here && went.hit),
      .clear  (c_exact && (c_clear || c_q.flows && c_q.op == OP_DEL) || !c_exact && went.fill),
      .count  (!c_exact),
      .index  (went.place),
      .bytes,
      .from_packets(c_exact ? '0 : from_q[S_AGAIN].packets),
      .from_total  (c_exact ? '0 : from_q[S_AGAIN].bytes),
      .packets(packets[2]),
      .total  (totals[2]),
      .old_packets,
      .old_total(old_bytes)
  );

  // The sum of a rule's two counts, or an entry's one: its low half, and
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
    return '{a: c_q.exact ? counts[2] : counts[0], b: c_q.exact ? 64'd0 : counts[1]};
  endfunction

  function automatic sum_t halves(pair_t p);
    return '{a: p.a[63:32], b: p.b[63:32], low: 33'(p.a[31:0]) + 33'(p.b[31:0])};
  endfunction

  function automatic logic [63:0] joined(sum_t s);
    return {s.a + s.b + 32'(s.low[32]), s.low[31:0]};
  endfunction

  always_ff @(posedge clk) begin
    head_q           <= head;
    frame_q[S_IN]    <= '{
        desc: desc, packet_out: packet_out, drop: drop, back: back, park: back_park
    };
    key_q[S_KEY+1]   <= parsed;
    rule_q[S_RULE+1] <= rule;
    found_q[S_CONN+1] <= found;
    to_q             <= {to_q[S_DEST-1:S_AGAIN+1], to};
    layers_q[S_KEY+1] <= layers;
    for (int s = S_KEY + 2; s <= S_AGAIN; s++) layers_q[s] <= layers_q[s-1];
    for (int s = 1; s <= S_DEST; s++) frame_q[s] <= frame_q[s-1];
    for (int s = S_KEY + 2; s <= S_CONN; s++) key_q[s] <= key_q[s-1];
    for (int s = S_RULE + 2; s <= S_AGAIN; s++) rule_q[s] <= rule_q[s-1];
    for (int s = S_CONN + 2; s <= S_AGAIN; s++) found_q[s] <= found_q[s-1];
    wipe_q <= wipe_q + 1'b1;

    if (start) c_q <= cmd;
    // Of a match set, whether it was, and where.
    if (cmd_q[S_AGAIN]) begin
      cmd_result.ok    <= !c_q.exact || !c_clear || went.room || c_q.flows;
      cached_q         <= went.room || !c_q.flows;
      cmd_result.entry <= 16'(went.place);
    end
    two_packets_q      <= taken(packets);
    two_bytes_q        <= taken(totals);
    sum_packets_q      <= halves(two_packets_q);
    sum_bytes_q        <= halves(two_bytes_q);
    // Held for a command that is not done yet.
    if (cmd_q[S_DONE-1]) begin
      cmd_result.packets <= joined(sum_packets_q) | {64{!cached_q}};
      cmd_result.bytes   <= joined(sum_bytes_q) | {64{!cached_q}};
    end

    if (!rst_n) valid_q <= '0;
    else begin
      valid_q            <= {valid_q[S_DEST-1:0], valid && take};
      valid_q[S_AGAIN+1] <= valid_q[S_AGAIN] && !parks;
    end
    if (table_rst) begin
      cmd_q    <= '0;
      c_busy_q <= 1'b0;
    end else begin
      cmd_q <= {cmd_q[S_DONE-1:0], start};
      if (start) c_busy_q <= 1'b1;
      else if (cmd_result.done) c_busy_q <= 1'b0;
    end
  end

  // One of what is in memory is done once what it let go of is there.
  assign cmd_result.done = c_busy_q && (c_q.flows ? flows_out.written : cmd_q[S_DONE]);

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
  assign unused = ^{first.action, again.action, went.vports, c_q.valid, c_q.sel};

endmodule

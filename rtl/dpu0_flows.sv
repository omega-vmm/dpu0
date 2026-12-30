// The exact table whole, in the memory of the DPU's OS, of which dpu0_exact
// then has the entries in use: a cache. It is 1 << log2 sets of FLOW_WAYS
// entries, FLOW_LEN bytes each, from `base`, a match's set the low bits of
// its CRC-32 (the kernel's crc32_le from 0), of its number, little-endian,
// and its value. An entry's bytes are
//   0      1 if there is one            2-3    its edit
//   4      its action                   5      its vports or state
//   6-7    its table                    8-     its value
//   48-55  its frames                   56-63  its bytes
// as its command has it (dpu0_ctrl). The eSwitch writes its counts alone, as
// it lets go of it, and reads them with it.
//
// A frame whose entry is not cached is parked, `park`, in one of PARK places;
// its set is read, and it goes back to the classifier, back_*, with what was
// there, `answer`. `guarded` has those whose match may be that of a frame
// parked or gone back, by GUARDS parts of the matches: they are parked too,
// and those of a part go back in the order they were parked. One that is
// parked for that alone, its entry cached, needs no read, unless the entry
// is let go of while it waits. So a flow is parked no longer than it takes to
// read its own part. With no place, `full`, a frame is dropped, and `lost`
// counts it.
//
// A read is not to miss counts under way to memory, nor an answer to have
// those of before: a set being written is not read until it is, and one
// written since it was read is read again.
module dpu0_flows
  import dpu0_pkg::*;
#(
    parameter int DATA_W = 512
) (
    input  logic               clk,
    input  logic               rst_n,
    input  logic               table_rst,

    // The classifier's (flows_in_t), whose cycles are:
    //   set       base and log2 are where it is, from now to the tables' reset
    //   keep      a frame has match keep_match, and if it is back, from place
    //             ask_park, its answer is out four cycles after
    //   guard     a frame is of this part: guarded is out the cycle after
    //   park      a frame to park, unless full, its first beat the cycle after;
    //             park_need, its entry is not cached
    //   done      a frame that is back is let go of, and after, gone, its part
    //   evict     an entry, whose place in memory is evict_home, is let go of,
    //             and its part evict_guard, and later, in order, counts_valid,
    //             with its counts
    //   wait_     a command waits until, waited, the frames parked before it
    //             have gone back or, with wait_all, nothing is under way
    //   hold      no frame is to go back
    //   settle    and until, written, what was let go of is in memory
    input  flows_in_t          in,
    output flows_out_t         out,

    // A frame to go back, until taken; its place goes with it.
    output logic               back_valid,
    input  logic               back_taken,
    output desc_t              back_desc,
    output logic [511:0]       back_head,
    output logic [PARK_W-1:0]  back_park,

    output logic               ar_valid,
    input  logic               ar_ready,
    output logic [63:0]        ar_addr,
    output logic [7:0]         ar_len,
    input  logic               r_valid,
    input  logic [DATA_W-1:0]  r_data,
    input  logic               r_err,
    input  logic               r_last,
    output logic               w_valid,
    input  logic               w_ready,
    output logic [63:0]        w_addr,
    output logic [DATA_W-1:0]  w_data,
    output logic [DATA_W/8-1:0] w_strb,
    input  logic               b_valid,

    // The places taken, but by a frame gone back, and their frames' slots.
    output logic [PARK-1:0]             holds,
    output logic [PARK-1:0][SLOT_W-1:0] slots,
    // Frames dropped for want of a place, and whether it is yet to use memory.
    output logic [31:0]        lost,
    output logic               active,
    output logic               busy
);

  // The classifier's, by name.
  logic               set, keep, park, park_need, done, gone, evict;
  logic               counts_valid, wait_, wait_all, hold, settle;
  logic               on, guarded, full, waited, written;
  logic [63:0]        set_base, packets, bytes;
  logic [4:0]         set_log2;
  logic [SLOT_W-1:0]  keep_slot;
  exact_t             keep_match, ask_match;
  logic [PARK_W-1:0]  ask_park, done_park, gone_park;
  logic [GUARD_W-1:0] guard, park_guard, evict_guard;
  desc_t              park_desc;
  logic [511:0]       park_head;
  home_t              evict_home;
  answer_t            answer;

  assign {set, set_base, set_log2, keep, keep_slot, keep_match, ask_park, guard, park, park_need,
          park_desc, park_guard, park_head, done, done_park, gone, gone_park, evict, evict_home,
          evict_guard, counts_valid, packets, bytes, wait_, wait_all, hold, settle} = in;
  assign ask_match = keep_match;
  assign out = '{on: on, guarded: guarded, full: full, answer: answer, waited: waited,
                 written: written};

  localparam int CRC_BITS = $bits(exact_t);
  localparam int WRITES   = 16;
  localparam int WR_W     = $clog2(WRITES);

  typedef logic [PARK_W-1:0] park_t;
  typedef logic [FLOW_SET_W-1:0] fset_t;

  if (DATA_W != 512 || 8 + EXACT_LEN > 48 || 1 << PARK_W != PARK) begin : g_check
    $error("an entry of %0d bytes and its counts are past %0d", 8 + EXACT_LEN, FLOW_LEN);
  end

  // Bit b of a match's CRC is the parity of its bits in CRC[b].
  // The match's bits go in from its number's lowest, then its value's.
  typedef logic [31:0][CRC_BITS-1:0] crc_t;

  function automatic crc_t crc_masks();
    logic [31:0] r;
    r = 32'hedb88320;
    for (int i = CRC_BITS - 1; i >= 0; i--) begin
      for (int b = 0; b < 32; b++) crc_masks[b][i < 16 ? CRC_BITS - 16 + i : i - 16] = r[b];
      r = {1'b0, r[31:1]} ^ (r[0] ? 32'hedb88320 : 32'd0);
    end
  endfunction

  localparam crc_t CRC = crc_masks();

  logic [63:0] base_q;
  fset_t       mask_q;

  always_ff @(posedge clk) begin
    if (set) begin
      base_q <= set_base;
      mask_q <= fset_t'((32'd1 << set_log2) - 32'd1);
    end
    if (table_rst) on <= 1'b0;
    else if (set) on <= 1'b1;
  end

  // The places. Of each: that its set is known; that it is to be read, was
  // asked for, or was read, and had its entry; that the set was written since
  // it was asked for; that one of its part, prev_q, is to go before it; that
  // it is the last of its part; and that it has gone back.
  logic [PARK-1:0]    used_q, hashed_q, need_q, asked_q, got_q, found_q, stale_q, blocked_q;
  logic [PARK-1:0]    newest_q, back_q;
  desc_t              desc_q[PARK];
  logic [GUARD_W-1:0] guard_q[PARK];
  park_t              prev_q[PARK];
  fset_t              set_q[PARK];
  home_t              home_q[PARK];
  logic               parked;

  // The place for the next, picked ahead, and the one for that after it.
  park_t              at, at_after;
  logic               at_free_q;
  logic [PARK-1:0]    spare;

  assign full   = !at_free_q;
  assign parked = park && !full;
  assign spare  = ~used_q & ~(PARK'(at_free_q) << at);

  always_comb begin
    at_after = '0;
    for (int p = PARK - 1; p >= 0; p--) if (spare[p]) at_after = park_t'(p);
  end

  always_ff @(posedge clk) begin
    if (parked || !at_free_q) at <= at_after;
    if (!rst_n) at_free_q <= 1'b0;
    else if (parked || !at_free_q) at_free_q <= spare != '0;
  end

  for (genvar p = 0; p < PARK; p++) begin : g_holds
    assign holds[p] = used_q[p] && !back_q[p];
    assign slots[p] = desc_q[p].slot;
  end

  // The one that a frame parked is to go after.
  logic  after;
  park_t prev;

  always_comb begin
    after = 1'b0;
    prev  = '0;
    for (int p = 0; p < PARK; p++) begin
      if (holds[p] && newest_q[p] && guard_q[p] == park_guard) begin
        after = 1'b1;
        prev |= park_t'(p);
      end
    end
  end

  // The next of `of` in turn: the first of those past the last, or of all.
  function automatic park_t turn(logic [PARK-1:0] of, logic [PARK-1:0] past);
    turn = '0;
    for (int p = PARK - 1; p >= 0; p--) begin
      if ((of & past) != '0 ? of[p] && past[p] : of[p]) turn = park_t'(p);
    end
  endfunction

  function automatic logic [PARK-1:0] past(park_t last);
    for (int p = 0; p < PARK; p++) past[p] = park_t'(p) > last;
  endfunction

  // Its match, read as it is parked, and the cycle after kept by its place,
  // with its first beat; and its set the cycle after that.
  exact_t match1;
  logic   parked1_q, parked2_q;
  park_t  at1_q, at2_q;
  logic [31:0] crc_q;

  sdpram #(
      .WORDS(SLOTS),
      .W    ($bits(exact_t))
  ) u_matches (
      .clk,
      .we   (keep),
      .waddr(keep_slot),
      .wdata(keep_match),
      .re   (1'b1),
      .raddr(park_desc.slot),
      .rdata(match1)
  );

  always_ff @(posedge clk) begin
    at1_q <= at;
    at2_q <= at1_q;
    for (int b = 0; b < 32; b++) crc_q[b] <= ^(match1 & CRC[b]);
    parked1_q <= rst_n && parked;
    parked2_q <= rst_n && parked1_q;
  end

  // Reads, each in turn: a place is picked; its set is known, and it is as
  // good as asked for, so that one written from here on is stale; whether one
  // written before is yet to be in memory; and if not, it is asked for, else
  // it is to be again.
  typedef enum logic [1:0] {A_PICK, A_SET, A_CHECK, A_ASK} ask_t;

  ask_t            ask_q;
  park_t           asking_q, answering;
  fset_t           ask_set_q;
  logic [63:0]     ask_addr_q;
  logic            clash, clash_q, asked, refused;
  logic [PARK-1:0] wanting, asking_past_q;
  logic [PARK_W:0] unanswered;

  assign wanting  = holds & hashed_q & need_q;
  assign ar_valid = ask_q == A_ASK && on && !clash_q;
  assign ar_addr  = ask_addr_q;
  assign ar_len   = 8'(FLOW_WAYS - 1);
  assign asked    = ar_valid && ar_ready;
  assign refused  = ask_q == A_ASK && (!on || clash_q);

  always_ff @(posedge clk) begin
    if (ask_q == A_PICK) asking_q <= turn(wanting, asking_past_q);
    asking_past_q <= past(asking_q);
    ask_set_q  <= set_q[asking_q];
    clash_q    <= ask_q == A_CHECK ? clash : clash_q;
    ask_addr_q <= base_q + (64'(ask_set_q) << $clog2(FLOW_WAYS * FLOW_LEN));
    if (!rst_n) ask_q <= A_PICK;
    else begin
      case (ask_q)
        A_PICK:  if (on && wanting != '0) ask_q <= A_SET;
        A_SET:   ask_q <= A_CHECK;
        A_CHECK: ask_q <= A_ASK;
        default: if (asked || refused) ask_q <= A_PICK;
      endcase
    end
  end

  fifo #(
      .T    (park_t),
      .DEPTH(PARK)
  ) u_asked (
      .clk,
      .rst_n,
      .push (asked),
      .wdata(asking_q),
      .pop  (r_valid && r_last),
      .head (answering),
      .count(unanswered)
  );

  // Its set, an entry a beat: held, compared, and then the one it is in.
  typedef struct packed {
    logic             first;
    logic             last;
    park_t            park;
    logic [FLOW_WAY_W-1:0] way;
  } beat_t;

  typedef struct packed {
    logic        found;
    logic        err;
    result_t     result;
    home_t       home;
    logic [63:0] packets;
    logic [63:0] bytes;
  } stored_t;

  logic                  r1_q, r2_q, r3_q, err1_q, err2_q;
  logic [FLOW_WAY_W-1:0] way_q;
  beat_t                 b1_q, b2_q, b3_q;
  logic [DATA_W-1:0]     data1_q;
  exact_t                want;
  stored_t               one2_q, sum_q;
  logic [1:0]            same2_q;
  exact_t                have;

  sdpram #(
      .WORDS(PARK),
      .W    ($bits(exact_t))
  ) u_wants (
      .clk,
      .we   (parked1_q),
      .waddr(at1_q),
      .wdata(match1),
      .re   (1'b1),
      .raddr(answering),
      .rdata(want)
  );

  localparam logic [7:0] ACTION_DROP = 8'd1, ACTION_NEXT = 8'd4;
  localparam int HALF = $bits(exact_t) / 2;

  assign have = '{number: data1_q[63:48], value: data1_q[64+:8*EXACT_LEN]};

  always_ff @(posedge clk) begin
    b1_q    <= '{first: way_q == '0, last: r_last, park: answering, way: way_q};
    data1_q <= r_data;
    err1_q  <= r_err;

    b2_q    <= b1_q;
    err2_q  <= err1_q;
    same2_q <= {have[$bits(exact_t)-1:HALF] == want[$bits(exact_t)-1:HALF],
                have[HALF-1:0] == want[HALF-1:0]};
    one2_q  <= '{
        found:   data1_q[0],
        err:     1'b0,
        result:  '{
            on:   data1_q[39:32] == ACTION_NEXT,
            data: data1_q[39:32] == ACTION_DROP ? 8'd0 : data1_q[47:40],
            edit: data1_q[16+:EDIT_W]
        },
        home:    '{set: set_q[b1_q.park], way: b1_q.way},
        packets: data1_q[8*48+:64],
        bytes:   data1_q[8*56+:64]
    };

    b3_q <= b2_q;
    if (r2_q) begin
      if (one2_q.found && same2_q == '1 && !err2_q) begin
        sum_q     <= one2_q;
        sum_q.err <= !b2_q.first && sum_q.err;
      end else if (b2_q.first) begin
        sum_q     <= '0;
        sum_q.err <= err2_q;
      end else begin
        sum_q.err <= sum_q.err || err2_q;
      end
    end

    if (!rst_n) begin
      r1_q  <= 1'b0;
      r2_q  <= 1'b0;
      r3_q  <= 1'b0;
      way_q <= '0;
    end else begin
      r1_q <= r_valid;
      r2_q <= r1_q;
      r3_q <= r2_q && b2_q.last;
      if (r_valid) way_q <= r_last ? '0 : way_q + 1'b1;
    end
  end

  // What a frame gone back has: that, if its match is what it was, as the
  // rules may have changed.
  exact_t  was;
  stored_t stored, stored2_q;
  exact_t  ask_match1_q;
  logic [1:0] is2_q;
  answer_t answer3_q;
  logic    unread1_q, unread2_q;  // it was parked for its entry in the cache

  sdpram #(
      .WORDS(PARK),
      .W    ($bits(exact_t))
  ) u_were (
      .clk,
      .we   (parked1_q),
      .waddr(at1_q),
      .wdata(match1),
      .re   (1'b1),
      .raddr(ask_park),
      .rdata(was)
  );

  sdpram #(
      .WORDS(PARK),
      .W    ($bits(stored_t))
  ) u_stored (
      .clk,
      .we   (r3_q),
      .waddr(b3_q.park),
      .wdata(sum_q),
      .re   (1'b1),
      .raddr(ask_park),
      .rdata(stored)
  );

  always_ff @(posedge clk) begin
    ask_match1_q <= ask_match;
    stored2_q    <= stored;
    is2_q        <= {was[$bits(exact_t)-1:HALF] == ask_match1_q[$bits(exact_t)-1:HALF],
                     was[HALF-1:0] == ask_match1_q[HALF-1:0]};
    unread1_q    <= !got_q[ask_park];
    unread2_q    <= unread1_q;
    answer3_q    <= '{
        found:   stored2_q.found && !unread2_q && is2_q == '1,
        unsure:  stored2_q.err || unread2_q || is2_q != '1,
        result:  stored2_q.result,
        home:    stored2_q.home,
        packets: stored2_q.packets,
        bytes:   stored2_q.bytes
    };
    answer       <= answer3_q;
  end

  // Going back, each in turn: one is picked; its first beat is read; whether
  // it may go is known; and it goes once it may, or if it may not, another is
  // picked. So each is FILL_GAP cycles behind the last, and finds the entry
  // that it may have put in the cache. One of another entry waits until it has,
  // since that may be in the entry's place.
  localparam int FILL_GAP = 4;

  logic            evicted_q;  // an entry was let go of the cycle before

  park_t           going_q;
  typedef enum logic [1:0] {G_PICK, G_READ, G_CHECK, G_GO} go_t;

  go_t             go_q;
  logic            held, may_q, room_q;
  logic [2:0]      gap_q;
  logic [WR_W:0]   writes_q;
  logic [PARK_W:0] under_way_q;
  logic [PARK-1:0] can, taken, going_is_q, going_past_q;

  // The one going's.
  logic [GUARD_W-1:0] going_guard_q;
  home_t              going_home_q;
  logic               going_found_q, going_got_q;

  assign can   = holds & hashed_q & ~blocked_q & ~asked_q & (~need_q | {PARK{!on}});
  assign taken = {PARK{back_taken}} & going_is_q;

  always_comb begin
    held = 1'b0;
    for (int p = 0; p < PARK; p++) begin
      if (back_q[p] && found_q[p] && guard_q[p] == going_guard_q &&
          (going_found_q ? home_q[p] != going_home_q : !going_got_q)) held = 1'b1;
    end
  end

  // What it may was so the cycle before: a set written then may be its own.
  assign back_valid = go_q == G_GO && may_q && !evicted_q && !hold && room_q;
  assign back_park  = going_q;

  always_ff @(posedge clk) begin
    if (go_q == G_PICK) going_q <= turn(can, going_past_q);
    going_past_q  <= past(going_q);
    going_is_q    <= PARK'(1) << going_q;
    going_guard_q <= guard_q[going_q];
    going_home_q  <= home_q[going_q];
    going_found_q <= found_q[going_q];
    going_got_q   <= got_q[going_q];

    may_q     <= (can & going_is_q) != '0 && !held;
    room_q    <= 32'(writes_q) + 32'(under_way_q) < WRITES - 3;
    back_desc <= desc_q[going_q];
    if (!rst_n) begin
      go_q    <= G_PICK;
      going_q <= '0;
    end else begin
      case (go_q)
        G_PICK:  if (can != '0) go_q <= G_READ;
        G_READ:  go_q <= G_CHECK;
        G_CHECK: go_q <= G_GO;
        default: if (back_taken || !may_q) go_q <= G_PICK;
      endcase
    end
  end

  sdpram #(
      .WORDS(PARK),
      .W    (512)
  ) u_heads (
      .clk,
      .we   (parked1_q),
      .waddr(at1_q),
      .wdata(park_head),
      .re   (1'b1),
      .raddr(going_q),
      .rdata(back_head)
  );

  // Counts to write, from when their entry is let go of until they are
  // written, in order: tail, those whose counts are here, those sent, head.
  logic [WR_W-1:0]   w_tail_q, w_have_q, w_send_q, w_head_q;
  logic [WRITES-1:0] w_used_q, w_ready_q;
  home_t             w_home_q[WRITES];
  logic [127:0]      w_counts_q[WRITES];
  logic              w_due, w_free, w_next, w_skip, w_done;

  always_comb begin
    clash = 1'b0;
    for (int w = 0; w < WRITES; w++) begin
      if (w_used_q[w] && w_home_q[w].set == ask_set_q) clash = 1'b1;
    end
  end

  // The next to be sent, then with its address, until taken. Without memory any
  // more, one that is not yet that far is no more to be.
  logic         w_next_q;
  home_t        w_next_home_q;
  logic [127:0] w_next_counts_q, w_sent_counts_q;

  assign w_due  = w_used_q[w_send_q] && w_ready_q[w_send_q];
  assign w_free = !w_valid || w_ready;
  assign w_next = w_due && on && (!w_next_q || w_free);
  assign w_skip = w_due && !on && w_send_q == w_head_q;
  assign w_data = {w_sent_counts_q, 384'd0};
  assign w_strb = {16'hffff, 48'd0};
  assign w_done = b_valid || w_skip;

  always_ff @(posedge clk) begin
    if (w_next) begin
      w_next_home_q   <= w_home_q[w_send_q];
      w_next_counts_q <= w_counts_q[w_send_q];
    end
    if (w_free) begin
      w_addr          <= base_q + (64'(w_next_home_q) << $clog2(FLOW_LEN));
      w_sent_counts_q <= w_next_counts_q;
    end
    if (!rst_n) begin
      w_next_q <= 1'b0;
      w_valid  <= 1'b0;
    end else begin
      if (w_next) w_next_q <= 1'b1;
      else if (w_free) w_next_q <= 1'b0;
      if (w_free) w_valid <= w_next_q;
    end
  end

  // The parts of the frames parked, and gone back.
  logic [PARK_W:0]    parts_q[GUARDS];
  logic [GUARDS-1:0]  some;

  for (genvar g = 0; g < GUARDS; g++) begin : g_some
    assign some[g] = parts_q[g] != '0;
  end

  logic               gone_q;
  logic [GUARD_W-1:0] gone_guard_q, guard_done_q[PARK];
  // A command's wait, for those that are to go back, and for it to be as far
  // behind the last as another frame is, to find what that puts in the cache;
  // and for how many writes.
  logic            waiting_q, settling_q;
  logic [PARK-1:0] left_q;
  logic [WR_W:0]   unwritten_q;

  assign waited  = wait_all ? !active && used_q == '0 : waiting_q && left_q == '0 && gap_q == '0;
  assign written = settling_q && unwritten_q == '0;

  // The part of an entry let go of the cycle before, which one parked now had
  // seen.
  logic [GUARD_W-1:0] evicted_guard_q;

  always_ff @(posedge clk) begin
    guarded         <= some[guard] || parked && park_guard == guard;
    evicted_guard_q <= evict_guard;
    if (parked) begin
      desc_q[at]  <= park_desc;
      guard_q[at] <= park_guard;
      prev_q[at]  <= prev;
    end
    if (parked2_q) set_q[at2_q] <= fset_t'(crc_q) & mask_q;
    if (r3_q) home_q[b3_q.park] <= sum_q.home;
    if (evict) w_home_q[w_tail_q] <= evict_home;
    if (counts_valid) w_counts_q[w_have_q] <= {bytes, packets};

    if (!rst_n) begin
      used_q      <= '0;
      hashed_q    <= '0;
      need_q      <= '0;
      asked_q     <= '0;
      got_q       <= '0;
      found_q     <= '0;
      stale_q     <= '0;
      blocked_q   <= '0;
      newest_q    <= '0;
      back_q      <= '0;
      under_way_q <= '0;
      evicted_q   <= 1'b0;
      lost        <= '0;
      gap_q      <= '0;
      w_tail_q   <= '0;
      w_have_q   <= '0;
      w_send_q   <= '0;
      w_head_q   <= '0;
      w_used_q   <= '0;
      w_ready_q  <= '0;
      writes_q   <= '0;
      waiting_q  <= 1'b0;
      settling_q <= 1'b0;
      for (int g = 0; g < GUARDS; g++) parts_q[g] <= '0;
    end else begin
      if (parked2_q) hashed_q[at2_q] <= 1'b1;
      if (ask_q == A_SET) begin
        need_q[asking_q]  <= 1'b0;
        asked_q[asking_q] <= 1'b1;
      end else if (refused) begin
        need_q[asking_q]  <= 1'b1;
        asked_q[asking_q] <= 1'b0;
        stale_q[asking_q] <= 1'b0;
      end
      if (r3_q) begin
        asked_q[b3_q.park] <= 1'b0;
        stale_q[b3_q.park] <= 1'b0;
        need_q[b3_q.park]  <= stale_q[b3_q.park];
        got_q[b3_q.park]   <= !stale_q[b3_q.park];
        found_q[b3_q.park] <= !stale_q[b3_q.park] && sum_q.found;
      end
      // What was read of a set to be written is to be read again, and so is
      // one for an entry that was cached.
      evicted_q <= evict;
      for (int p = 0; p < PARK; p++) begin
        if (evict && holds[p] && !taken[p]) begin
          if ((ask_q == A_SET || refused) && asking_q == park_t'(p)) begin
            // It is yet to be read as it is.
          end else if (asked_q[p] && set_q[p] == evict_home.set) begin
            if (r3_q && b3_q.park == park_t'(p)) begin
              need_q[p]  <= 1'b1;
              got_q[p]   <= 1'b0;
              found_q[p] <= 1'b0;
            end else stale_q[p] <= 1'b1;
          end else if (got_q[p] ? set_q[p] == evict_home.set
                                : !asked_q[p] && guard_q[p] == evict_guard) begin
            need_q[p]  <= 1'b1;
            got_q[p]   <= 1'b0;
            found_q[p] <= 1'b0;
          end
        end
        if (back_taken && blocked_q[p] && prev_q[p] == going_q) blocked_q[p] <= 1'b0;
        if (taken[p]) back_q[p] <= 1'b1;
      end

      gap_q       <= back_taken && going_found_q ? 3'(FILL_GAP - 1) : gap_q - 3'(gap_q != '0);
      under_way_q <= under_way_q + (PARK_W + 1)'(back_taken) - (PARK_W + 1)'(done);
      if (done) begin
        used_q[done_park]  <= 1'b0;
        back_q[done_park]  <= 1'b0;
        found_q[done_park] <= 1'b0;
      end

      // One parked, whose entry may have gone as it was.
      if (parked) begin
        if (after) newest_q[prev] <= 1'b0;
        used_q[at]    <= 1'b1;
        hashed_q[at]  <= 1'b0;
        need_q[at]    <= park_need || evict && evict_guard == park_guard ||
                         evicted_q && evicted_guard_q == park_guard;
        asked_q[at]   <= 1'b0;
        got_q[at]     <= 1'b0;
        found_q[at]   <= 1'b0;
        stale_q[at]   <= 1'b0;
        blocked_q[at] <= after && !taken[prev];
        newest_q[at]  <= 1'b1;
      end
      if (park && full) lost <= lost + 1'b1;
      for (int g = 0; g < GUARDS; g++) begin
        parts_q[g] <= parts_q[g] + (PARK_W + 1)'(parked && park_guard == GUARD_W'(g)) -
                      (PARK_W + 1)'(gone_q && gone_guard_q == GUARD_W'(g));
      end

      if (evict) begin
        w_tail_q            <= w_tail_q + 1'b1;
        w_used_q[w_tail_q]  <= 1'b1;
        w_ready_q[w_tail_q] <= 1'b0;
      end
      if (counts_valid) begin
        w_have_q            <= w_have_q + 1'b1;
        w_ready_q[w_have_q] <= 1'b1;
      end
      if (w_next || w_skip) w_send_q <= w_send_q + 1'b1;
      if (w_done) begin
        w_head_q           <= w_head_q + 1'b1;
        w_used_q[w_head_q] <= 1'b0;
      end
      writes_q <= writes_q + (WR_W + 1)'(evict) - (WR_W + 1)'(w_done);

      waiting_q <= wait_ && !wait_all;
      left_q    <= (waiting_q ? left_q : holds | PARK'(parked) << at) & ~taken;
      if (table_rst) settling_q <= 1'b0;
      else if (settle) begin
        settling_q  <= 1'b1;
        unwritten_q <= writes_q - (WR_W + 1)'(w_done);
      end else if (written) settling_q <= 1'b0;
      else if (w_done && unwritten_q != '0) unwritten_q <= unwritten_q - 1'b1;
    end
  end

  // The part of a frame gone, kept past its place, which another may have.
  always_ff @(posedge clk) begin
    gone_q       <= rst_n && gone;
    gone_guard_q <= guard_done_q[gone_park];
    for (int p = 0; p < PARK; p++) if (taken[p]) guard_done_q[p] <= going_guard_q;
  end

  assign active = on || writes_q != '0 || unanswered != '0 || r1_q || r2_q || r3_q;
  assign busy   = used_q != '0 || writes_q != '0 || unanswered != '0 || wait_;

`ifndef SYNTHESIS
  always_ff @(posedge clk) begin
    if (rst_n) begin
      assert (!evict || writes_q != (WR_W + 1)'(WRITES)) else $error("no place for counts");
      assert (!done || used_q[done_park] && back_q[done_park])
      else $error("a place given up that is not back");
      assert (!back_taken || gap_q == '0) else $error("a frame too near one that fills the cache");
      assert (!back_taken || back_valid) else $error("a frame taken that is not going back");
    end
  end
`endif

  logic unused;
  assign unused = ^{crc_q, data1_q, b3_q};

endmodule

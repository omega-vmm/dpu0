// The eSwitch's editor: what a rule or an entry has done to the headers of a
// frame that it forwards, a P4 action's assignments. An edit (edit_t), one of
// EDITS, is up to EDIT_OPS writes to a frame's first beat, each where a header
// is that the parser found (dpu0_parser) and none if it did not; and IPv4's
// checksum made up for them, as RFC 1624 has it, so that one that was wrong
// stays so. All are of the beat as it was, and no two write a byte.
//
// Each frame's first beat, head, is kept by its slot as it is classified, and
// EDIT_STAGES cycles after its edit is given, on go, wr is its beat as edited,
// to write over that in the packet buffer. It takes a frame a cycle.
//
// set and del write edit `entry`: a frame that has it in the two cycles after
// may have either. Edit 0 is none, and is not to be written.
module dpu0_edit
  import dpu0_pkg::*;
(
    input  logic                  clk,
    input  logic                  rst_n,

    input  logic                  set,
    input  logic                  del,
    input  logic [EDIT_W-1:0]     entry,
    input  edit_t                 set_edit,

    input  logic                  keep,
    input  logic [SLOT_W-1:0]     keep_slot,
    input  logic [511:0]          head,

    input  logic                  go,
    input  logic [EDIT_W-1:0]     go_edit,
    input  logic [SLOT_W-1:0]     go_slot,
    input  layers_t               go_layers,
    // The first beat of the frame in go_slot, the cycle after.
    output logic [511:0]          went_head,

    output logic                  wr,
    output logic [SLOT_W-1:0]     wr_slot,
    output logic [511:0]          wr_data
);

  localparam int WORDS = BEAT / 2;

  typedef logic [BEAT-1:0][7:0] beat_t;

  // By stage: 1 the RAMs are read, 2 what they had, 3 where each op is, 4
  // which bytes it writes, 5 with what, 6 the beat written, 7 and 8 the
  // checksum's sum, 9 that in 16 bits, and 10 the whole.
  logic [EDIT_STAGES:1]             valid_q;
  logic [EDIT_STAGES:1][SLOT_W-1:0] slot_q;
  layers_t                          layers1_q, layers2_q;

  always_ff @(posedge clk) begin
    if (!rst_n) valid_q <= '0;
    else valid_q <= {valid_q[EDIT_STAGES-1:1], go && go_edit != '0};
    slot_q    <= {slot_q[EDIT_STAGES-1:1], go_slot};
    layers1_q <= go_layers;
    layers2_q <= layers1_q;
  end

  edit_t              edit1, edit2_q;
  beat_t              head1, head2_q, head3_q, head4_q, head5_q;

  sdpram #(
      .WORDS(EDITS),
      .W    ($bits(edit_t))
  ) u_edits (
      .clk,
      .we   (set || del),
      .waddr(entry),
      .wdata(set ? set_edit : '0),
      .re   (1'b1),
      .raddr(go_edit),
      .rdata(edit1)
  );

  sdpram #(
      .WORDS(SLOTS),
      .W    (512)
  ) u_heads (
      .clk,
      .we   (keep),
      .waddr(keep_slot),
      .wdata(head),
      .re   (1'b1),
      .raddr(go_slot),
      .rdata(head1)
  );

  always_ff @(posedge clk) begin
    edit2_q <= edit1;
    head2_q <= head1;
    head3_q <= head2_q;
    head4_q <= head3_q;
    head5_q <= head4_q;
  end

  assign went_head = head1;

  // Each op's bytes, from first to before upto, and what is to be added to
  // the number of each to have that of what it takes, of the data or, a
  // copy's, of the beat.
  typedef struct packed {
    logic       valid;
    logic       copy;
    logic       add;
    logic       sum;
    logic [6:0] first;
    logic [6:0] upto;
    logic [5:0] by;
  } place_t;

  place_t [EDIT_OPS-1:0]    place3_q;
  logic [EDIT_LEN-1:0][7:0] data3_q, data4_q;
  logic                     sum3_q, sum4_q, sum5_q;
  logic [5:0]               sum_at3_q, sum_at4_q, sum_at5_q;

  always_ff @(posedge clk) begin
    for (int o = 0; o < EDIT_OPS; o++) begin
      place3_q[o].valid <= edit2_q.ops[o].valid && layers2_q[edit2_q.ops[o].layer].valid &&
                           (!edit2_q.ops[o].copy || layers2_q[edit2_q.ops[o].from].valid);
      place3_q[o].copy  <= edit2_q.ops[o].copy;
      place3_q[o].add   <= edit2_q.ops[o].add;
      place3_q[o].sum   <= edit2_q.ops[o].layer == edit2_q.sum_layer;
      place3_q[o].first <= 7'(layers2_q[edit2_q.ops[o].layer].at) + 7'(edit2_q.ops[o].dst);
      place3_q[o].upto  <= 7'(layers2_q[edit2_q.ops[o].layer].at) + 7'(edit2_q.ops[o].dst) +
                           7'(edit2_q.ops[o].len);
      place3_q[o].by    <= edit2_q.ops[o].src - edit2_q.ops[o].dst -
                           layers2_q[edit2_q.ops[o].layer].at +
                           (edit2_q.ops[o].copy ? layers2_q[edit2_q.ops[o].from].at : 6'd0);
    end
    data3_q   <= edit2_q.data;
    data4_q   <= data3_q;
    sum3_q    <= edit2_q.sum && layers2_q[edit2_q.sum_layer].valid;
    sum_at3_q <= layers2_q[edit2_q.sum_layer].at + 6'd10;
    sum4_q    <= sum3_q;
    sum5_q    <= sum4_q;
    sum_at4_q <= sum_at3_q;
    sum_at5_q <= sum_at4_q;
  end

  // Then each byte of the beat's: what it takes, if anything.
  logic [BEAT-1:0]      take4_q, copy4_q, add4_q, summed4_q;
  logic [BEAT-1:0]      take5_q, add5_q, summed5_q;
  logic [BEAT-1:0][5:0] from4_q;
  beat_t                with5_q;

  always_ff @(posedge clk) begin
    for (int k = 0; k < BEAT; k++) begin
      logic [EDIT_OPS-1:0] by_op;
      logic [5:0]          from;
      logic                copy, add, summed;

      from   = '0;
      copy   = 1'b0;
      add    = 1'b0;
      summed = 1'b0;
      for (int o = 0; o < EDIT_OPS; o++) begin
        by_op[o] = place3_q[o].valid && 7'(k) >= place3_q[o].first && 7'(k) < place3_q[o].upto;
        from    |= {6{by_op[o]}} & (6'(k) + place3_q[o].by);
        copy    |= by_op[o] && place3_q[o].copy;
        add     |= by_op[o] && place3_q[o].add;
        summed  |= by_op[o] && place3_q[o].sum;
      end
      take4_q[k]   <= by_op != '0;
      from4_q[k]   <= from;
      copy4_q[k]   <= copy;
      add4_q[k]    <= add;
      summed4_q[k] <= summed;
      with5_q[k]   <= copy4_q[k] ? head4_q[from4_q[k]] : from4_q[k] < 6'(EDIT_LEN) ?
                      data4_q[from4_q[k][$clog2(EDIT_LEN)-1:0]] : 8'd0;
    end
    take5_q   <= take4_q;
    add5_q    <= add4_q;
    summed5_q <= summed4_q;
  end

  // The beat written, and for each 16-bit word of the checksum's header that
  // is, the new less the old: the new and the old's complement.
  beat_t                  new5, new6_q, new7_q, new8_q, new9_q;
  logic                   sum6_q, sum7_q, sum8_q, sum9_q;
  logic [5:0]             sum_at6_q, sum_at7_q, sum_at8_q, sum_at9_q;
  logic [WORDS-1:0][16:0] less6_q;
  logic [WORDS/4-1:0][18:0] four7_q;
  logic [22:0]            all8_q;
  logic [15:0]            old7_q, made9_q;

  always_comb begin
    for (int k = 0; k < BEAT; k++) begin
      new5[k] = !take5_q[k] ? head5_q[k] : with5_q[k] + (add5_q[k] ? head5_q[k] : 8'd0);
    end
  end

  always_ff @(posedge clk) begin
    new6_q    <= new5;
    new7_q    <= new6_q;
    new8_q    <= new7_q;
    new9_q    <= new8_q;
    sum6_q    <= sum5_q;
    sum7_q    <= sum6_q;
    sum8_q    <= sum7_q;
    sum9_q    <= sum8_q;
    sum_at6_q <= sum_at5_q;
    sum_at7_q <= sum_at6_q;
    sum_at8_q <= sum_at7_q;
    sum_at9_q <= sum_at8_q;
    for (int w = 0; w < WORDS; w++) begin
      less6_q[w] <= summed5_q[2*w] || summed5_q[2*w+1] ?
                    17'({new5[2*w], new5[2*w+1]}) +
                    17'({head5_q[2*w], head5_q[2*w+1]} ^ 16'hffff) : 17'd0;
    end
    for (int q = 0; q < WORDS / 4; q++) begin
      four7_q[q] <= 19'(less6_q[4*q]) + 19'(less6_q[4*q+1]) + 19'(less6_q[4*q+2]) +
                    19'(less6_q[4*q+3]);
    end
    old7_q <= {new6_q[sum_at6_q], new6_q[sum_at6_q+6'd1]} ^ 16'hffff;
  end

  always_ff @(posedge clk) begin
    logic [22:0] all;

    all = 23'(old7_q);
    for (int q = 0; q < WORDS / 4; q++) all += 23'(four7_q[q]);
    all8_q <= all;
  end

  // Ones' complement: what is carried out of 16 bits comes round, twice.
  logic [16:0] once;
  beat_t       out_q;

  assign once = 17'(all8_q[15:0]) + 17'(all8_q[22:16]);

  always_ff @(posedge clk) begin
    made9_q <= (once[15:0] + 16'(once[16])) ^ 16'hffff;
    out_q   <= new9_q;
    if (sum9_q) begin
      out_q[sum_at9_q]      <= made9_q[15:8];
      out_q[sum_at9_q+6'd1] <= made9_q[7:0];
    end
  end

  assign wr      = valid_q[EDIT_STAGES];
  assign wr_slot = slot_q[EDIT_STAGES];
  assign wr_data = out_q;

  if (EDIT_STAGES != 10 || 1 << EDIT_W != EDITS || EDIT_LEN > BEAT) begin : g_check
    $error("EDITS is %0d, not a power of two", EDITS);
  end

endmodule

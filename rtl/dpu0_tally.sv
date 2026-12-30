// A part of ENTRIES counters, 16 bits of each, in a RAM (dpu0_counters). Each
// cycle may take one operation, en, on entry `index`: clear zeroes it, and
// then `more`, given two cycles after, is added to it; or it has it start
// from `from`, given the cycle after it. The sum, and its carry, are out the
// third cycle after it, with `old`, what the entry had before.
module dpu0_tally #(
    parameter int ENTRIES,
    localparam int W = $clog2(ENTRIES)
) (
    input  logic         clk,
    input  logic         rst_n,

    input  logic         en,
    input  logic         clear,
    input  logic [W-1:0] index,
    input  logic [15:0]  from,
    input  logic [15:0]  more,
    output logic [15:0]  sum,
    output logic [15:0]  old,
    output logic         carry
);

  // The operation in each stage: 1 has what the RAM read, 2 adds to it, 3
  // writes its sum, and 4 has written it.
  logic         en1_q, en2_q, en3_q, clear_q;
  logic [W-1:0] index1_q, index2_q, index3_q;
  logic [15:0]  read, base_q, sum4_q;
  // The RAM was read before the operation one, two or three ahead wrote it.
  // Two or three ahead, its sum is known by stage 1, and one, by stage 2.
  logic         one_ahead_q, two_ahead_q, three_ahead_q, last_q, was_last_q;
  logic [15:0]  was_q;

  sdpram #(
      .WORDS(ENTRIES),
      .W    (16)
  ) u_ram (
      .clk,
      .we   (en3_q),
      .waddr(index3_q),
      .wdata(sum),
      .re   (en),
      .raddr(index),
      .rdata(read)
  );

  // Each sum it may be, as last_q comes too late to add after. They are kept,
  // or synthesis makes one adder of two, after last_q.
  (* keep *) logic [16:0] sum_sum, base_sum;

  assign sum_sum  = 17'(sum) + 17'(more);
  assign base_sum = 17'(base_q) + 17'(more);

  always_ff @(posedge clk) begin
    clear_q       <= clear;
    index1_q      <= index;
    index2_q      <= index1_q;
    index3_q      <= index2_q;
    one_ahead_q   <= en1_q && index1_q == index;
    two_ahead_q   <= en2_q && index2_q == index;
    three_ahead_q <= en3_q && index3_q == index;
    last_q        <= one_ahead_q && !clear_q;
    base_q        <= clear_q ? from : two_ahead_q ? sum : three_ahead_q ? sum4_q : read;
    {carry, sum}  <= last_q ? sum_sum : base_sum;
    sum4_q        <= sum;
    was_last_q    <= one_ahead_q;
    was_q         <= two_ahead_q ? sum : three_ahead_q ? sum4_q : read;
    old           <= was_last_q ? sum : was_q;
    if (!rst_n) begin
      en1_q <= 1'b0;
      en2_q <= 1'b0;
      en3_q <= 1'b0;
    end else begin
      en1_q <= en;
      en2_q <= en1_q;
      en3_q <= en2_q;
    end
  end

endmodule

// ENTRIES counters of frames and their bytes, in a RAM. Each cycle may take
// one operation, en, on entry `index`: count adds a frame of `bytes` bytes,
// clear zeroes it first, and neither reads it. The entry's counters once it
// is done are on packets and total two cycles after.
module dpu0_counters #(
    parameter int ENTRIES,
    localparam int W = $clog2(ENTRIES)
) (
    input  logic         clk,
    input  logic         rst_n,

    input  logic         en,
    input  logic         clear,
    input  logic         count,
    input  logic [W-1:0] index,
    input  logic [15:0]  bytes,
    output logic [63:0]  packets,
    output logic [63:0]  total
);

  typedef struct packed {
    logic [63:0] packets;
    logic [63:0] bytes;
  } counts_t;

  // The operation in each stage: 1 has what the RAM read, 2 writes its
  // counts, and 3 has written them.
  logic         en1_q, en2_q, clear_q, count_q;
  logic [W-1:0] index1_q, index2_q;
  logic [15:0]  bytes_q;
  counts_t      read, base, counts2_q, counts3_q;
  // The RAM was read before the operation one or two ahead wrote it.
  logic         one_ahead_q, two_ahead_q;

  sdpram #(
      .WORDS(ENTRIES),
      .W    ($bits(counts_t))
  ) u_ram (
      .clk,
      .we   (en2_q),
      .waddr(index2_q),
      .wdata(counts2_q),
      .re   (en),
      .raddr(index),
      .rdata(read)
  );

  assign base = clear_q ? '0 : one_ahead_q ? counts2_q : two_ahead_q ? counts3_q : read;

  assign packets = counts2_q.packets;
  assign total   = counts2_q.bytes;

  always_ff @(posedge clk) begin
    clear_q           <= clear;
    count_q           <= count;
    index1_q          <= index;
    bytes_q           <= bytes;
    one_ahead_q       <= en1_q && index1_q == index;
    two_ahead_q       <= en2_q && index2_q == index;
    index2_q          <= index1_q;
    counts2_q.packets <= base.packets + 64'(count_q);
    counts2_q.bytes   <= base.bytes + (count_q ? 64'(bytes_q) : 64'd0);
    counts3_q         <= counts2_q;
    if (!rst_n) begin
      en1_q <= 1'b0;
      en2_q <= 1'b0;
    end else begin
      en1_q <= en;
      en2_q <= en1_q;
    end
  end

endmodule

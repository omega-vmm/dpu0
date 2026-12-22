// ENTRIES counters of frames and their bytes, in RAMs. Each cycle may take
// one operation, en, on entry `index`: count adds a frame of `bytes` bytes,
// clear zeroes it first, and neither reads it. The entry's counters once it
// is done are on packets and total four cycles after.
//
// Each is in halves (dpu0_tally), the high one an operation behind the low
// one, whose carry it adds: a cycle adds 32 bits, not 64.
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

  logic         en_q, clear_q;
  logic [W-1:0] index_q;
  // What an operation adds to each count, one and two cycles after it.
  logic [15:0]  more1_q[2], more_q[2];
  logic [63:0]  counts[2];

  for (genvar c = 0; c < 2; c++) begin : g_count
    logic [31:0] low, low_q, high;
    logic        carry;

    dpu0_tally #(
        .ENTRIES(ENTRIES)
    ) u_low (
        .clk,
        .rst_n,
        .en,
        .clear,
        .index,
        .more (more_q[c]),
        .sum  (low),
        .carry
    );

    dpu0_tally #(
        .ENTRIES(ENTRIES)
    ) u_high (
        .clk,
        .rst_n,
        .en   (en_q),
        .clear(clear_q),
        .index(index_q),
        .more (16'(carry)),
        .sum  (high),
        /* verilator lint_off PINCONNECTEMPTY */
        .carry()
        /* verilator lint_on PINCONNECTEMPTY */
    );

    always_ff @(posedge clk) low_q <= low;
    assign counts[c] = {high, low_q};
  end

  assign packets = counts[0];
  assign total   = counts[1];

  always_ff @(posedge clk) begin
    en_q      <= en && rst_n;
    clear_q   <= clear;
    index_q   <= index;
    more1_q[0] <= 16'(count);
    more1_q[1] <= count ? bytes : '0;
    more_q     <= more1_q;
  end

endmodule

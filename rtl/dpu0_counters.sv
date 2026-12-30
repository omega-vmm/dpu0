// ENTRIES counters of frames and their bytes, in RAMs. Each cycle may take
// one operation, en, on entry `index`: count adds a frame of `bytes` bytes,
// clear has it start from from_*, zero or not, and neither reads it. The
// entry's counters once it is done are on packets and total six cycles after,
// and those before it on old_*.
//
// Each is in PARTS (dpu0_tally), each an operation behind the one below it,
// whose carry it adds: a cycle adds 16 bits, not 64.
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
    input  logic [63:0]  from_packets,
    input  logic [63:0]  from_total,
    output logic [63:0]  packets,
    output logic [63:0]  total,
    output logic [63:0]  old_packets,
    output logic [63:0]  old_total
);

  localparam int PARTS = 4;

  // The operation as each part has it, and what it adds to each count, one
  // and two cycles after it.
  logic [PARTS-1:0]        ens, clears;
  logic [PARTS-1:0][W-1:0] indexes;
  logic [15:0]             more1_q[2], more_q[2];
  logic [63:0]             counts[2], olds[2], froms1_q[2];

  for (genvar c = 0; c < 2; c++) begin : g_count
    logic [PARTS:0] carry;

    for (genvar p = 0; p < PARTS; p++) begin : g_part
      // The part's sums, from its own to that of PARTS - 1 - p before it.
      logic [PARTS-1-p:0][15:0] sums, befores;
      logic [p:0][15:0]         starts;  // what it starts from, for its turn

      dpu0_tally #(
          .ENTRIES(ENTRIES)
      ) u_tally (
          .clk,
          .rst_n,
          .en   (ens[p]),
          .clear(clears[p]),
          .index(indexes[p]),
          .from (starts[p]),
          .more (p == 0 ? more_q[c] : 16'(carry[p])),
          .sum  (sums[0]),
          .old  (befores[0]),
          .carry(carry[p+1])
      );

      if (p < PARTS - 1) begin : g_later
        always_ff @(posedge clk) begin
          sums[PARTS-1-p:1]    <= sums[PARTS-2-p:0];
          befores[PARTS-1-p:1] <= befores[PARTS-2-p:0];
        end
      end

      assign starts[0] = froms1_q[c][16*p+:16];
      if (p > 0) begin : g_starts
        always_ff @(posedge clk) starts[p:1] <= starts[p-1:0];
      end

      assign counts[c][16*p+:16] = sums[PARTS-1-p];
      assign olds[c][16*p+:16]   = befores[PARTS-1-p];
    end

    assign carry[0] = 1'b0;

    logic unused;
    assign unused = ^{carry[PARTS], carry[0]};
  end

  assign packets     = counts[0];
  assign total       = counts[1];
  assign old_packets = olds[0];
  assign old_total   = olds[1];

  assign {ens[0], clears[0], indexes[0]} = {en, clear, index};

  always_ff @(posedge clk) begin
    ens[PARTS-1:1]     <= rst_n ? ens[PARTS-2:0] : '0;
    clears[PARTS-1:1]  <= clears[PARTS-2:0];
    indexes[PARTS-1:1] <= indexes[PARTS-2:0];
    froms1_q[0]        <= from_packets;
    froms1_q[1]        <= from_total;
    more1_q[0]         <= 16'(count);
    more1_q[1]         <= count ? bytes : '0;
    more_q             <= more1_q;
  end

endmodule

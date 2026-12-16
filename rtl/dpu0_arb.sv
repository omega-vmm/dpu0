// A round-robin arbiter: grant is the first requester after the last one
// granted.
module dpu0_arb #(
    parameter int N
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic [N-1:0] req,
    output logic [N-1:0] grant
);

  localparam int W = N > 1 ? $clog2(N) : 1;

  logic [W-1:0] last_q;

  always_comb begin
    grant = '0;
    for (int i = N; i >= 1; i--) begin
      int r;
      r = (int'(last_q) + i) % N;
      if (req[r]) grant = N'(1) << r;
    end
  end

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      last_q <= W'(N - 1);
    end else begin
      for (int r = 0; r < N; r++) if (grant[r]) last_q <= W'(r);
    end
  end

endmodule

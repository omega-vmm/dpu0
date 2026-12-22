// A destination's frames out of the packet buffer (dpu0_esw), from its NQ
// queues in turn: the next frame of the next queue with one whose place has
// room, a beat as the buffer's read port is granted, on out_* the cycle
// after, with its queue and descriptor's vport. A frame's slot is let go,
// on free, as its last beat is read; the next frame is chosen once that beat is out, so
// that the place it went has said whether it has room for another.
module dpu0_egress
  import dpu0_pkg::*;
#(
    parameter int NQ
) (
    input  logic                  clk,
    input  logic                  rst_n,

    input  logic [NQ-1:0]         q_valid,
    input  desc_t                 q_desc[NQ],
    input  logic [NQ-1:0]         room,
    output logic [NQ-1:0]         pop,

    output logic                  rd,
    input  logic                  rd_granted,
    output logic [BUF_W-1:0]      rd_addr,
    input  logic [511:0]          rd_data,

    output logic                  free,
    output logic [SLOT_W-1:0]     free_slot,

    output logic                  out_valid,
    output logic                  out_last,
    output logic [6:0]            out_bytes,
    output logic [511:0]          out_data,
    output logic [$clog2(NQ+1)-1:0] out_q,
    output logic [2:0]            out_vport,

    output logic                  busy
);

  localparam int QW = $clog2(NQ + 1);

  logic            sending_q, out_v_q;
  desc_t           desc_q;
  // The frame's last beat, known as it is taken; the beat to read next,
  // unless all are read; and whether that out is the last.
  logic [BEAT_W-1:0] final_q, next_q;
  logic              read_q, last_q;

  assign rd        = sending_q && !read_q;
  assign rd_addr   = {desc_q.slot, next_q};
  assign free      = rd && rd_granted && next_q == final_q;
  assign free_slot = desc_q.slot;

  assign out_valid = out_v_q;
  assign out_last  = last_q;
  assign out_bytes = out_last && desc_q.len[5:0] != '0 ? 7'(desc_q.len[5:0]) : 7'(BEAT);
  assign out_data  = rd_data;
  assign out_vport = desc_q.vport;

  // The queue to take from: the first ready after the last taken.
  logic [NQ-1:0] ready, chosen;

  assign ready = q_valid & room & {NQ{!sending_q}};
  assign pop   = chosen;
  assign busy  = sending_q || ready != '0;

  rr_arb #(
      .N(NQ)
  ) u_arb (
      .clk,
      .rst_n,
      .req  (ready),
      .grant(chosen)
  );

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      sending_q <= 1'b0;
      out_v_q   <= 1'b0;
    end else begin
      out_v_q <= rd && rd_granted;
      if (rd && rd_granted) begin
        last_q <= free;
        read_q <= free;
        next_q <= next_q + 1'b1;
      end
      if (out_valid && out_last) sending_q <= 1'b0;
      for (int q = 0; q < NQ; q++) begin
        if (chosen[q]) begin
          sending_q <= 1'b1;
          desc_q    <= q_desc[q];
          out_q     <= QW'(q);
          final_q   <= BEAT_W'((q_desc[q].len - 1'b1) >> $clog2(BEAT));
          next_q    <= '0;
          read_q    <= 1'b0;
        end
      end
    end
  end

endmodule

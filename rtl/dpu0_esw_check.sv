// What must hold of the packet buffer's slots (dpu0_esw) in each cycle, in
// simulation: each slot is free, an ingress's, the classifier's, or that of
// a frame sent on, one of them and no two; and a frame sent on is counted,
// in refs, once for each queue and egress it is still for.
module dpu0_esw_check
  import dpu0_pkg::*;
#(
    parameter int N,
    parameter int NQUEUES
) (
    input logic                         clk,
    input logic                         rst_n,
    input logic [SLOTS-1:0]             free,
    input logic [N-1:0]                 holds,
    input desc_t                        frame_desc[N],
    input logic                         classifies,
    input logic [SLOT_W-1:0]            class_slot,
    // The slots in each queue, and the frames it holds.
    input logic [SLOTS-1:0]             queued[NQUEUES],
    input logic [$clog2(QDEPTH+1)-1:0]  count[NQUEUES],
    // The egresses with beats still to read, and their next.
    input logic [N-1:0]                 reads,
    input logic [N-1:0][BUF_W-1:0]      rd_addr,
    input logic [$clog2(NQUEUES+1)-1:0] refs[SLOTS]
);

  int users[SLOTS], owners[SLOTS];

  always_comb begin
    for (int s = 0; s < SLOTS; s++) begin
      users[s] = 0;
      for (int q = 0; q < NQUEUES; q++) users[s] += int'(queued[q][s]);
      for (int e = 0; e < N; e++) begin
        users[s] += int'(reads[e] && rd_addr[e][BUF_W-1:BEAT_W] == SLOT_W'(s));
      end
      owners[s] = int'(free[s]) + int'(classifies && class_slot == SLOT_W'(s)) +
                  int'(users[s] != 0);
      for (int i = 0; i < N; i++) owners[s] += int'(holds[i] && frame_desc[i].slot == SLOT_W'(s));
    end
  end

  always_ff @(posedge clk) begin
    if (rst_n) begin
      for (int s = 0; s < SLOTS; s++) begin
        assert (owners[s] == 1)
        else $error("slot %0d has %0d owners", s, owners[s]);
        assert (users[s] == 0 || int'(refs[s]) == users[s])
        else $error("slot %0d counts %0d users of %0d", s, refs[s], users[s]);
      end
      for (int q = 0; q < NQUEUES; q++) begin
        assert ($countones(queued[q]) == int'(count[q]))
        else $error("queue %0d holds a slot twice", q);
      end
    end
  end

endmodule

// A source's frames into the packet buffer (dpu0_esw): each into a slot, a
// beat as the buffer's write port is granted, then classified. A frame
// longer than a slot is dropped. A slot is the source's from its grant
// until its frame is classified. An abort, the source's reset, drops the
// frame coming in or waiting to be classified, its slot kept for the next;
// for as long as it lasts the source neither takes a slot, which it would
// lose, nor has a frame classified, which would give its slot away. rst_n,
// the eSwitch's reset, may come in the middle of a frame the source goes on
// with: the rest of it is dropped.
module dpu0_ingress
  import dpu0_pkg::*;
(
    input  logic             clk,
    input  logic             rst_n,
    input  logic             abort,

    input  logic             in_valid,
    input  logic             in_last,
    input  logic [6:0]       in_bytes,
    input  logic [511:0]     in_data,
    input  logic [2:0]       in_vport,
    input  logic             in_drop,
    output logic             in_ready,

    output logic             alloc,
    input  logic             alloc_granted,
    input  logic [SLOT_W-1:0] alloc_slot,

    output logic             wr,
    input  logic             wr_granted,
    output logic [BUF_W-1:0] wr_addr,

    // The frame to classify: where it is, its first beat, and whether it is
    // to be dropped, as in_drop said with its first beat.
    output logic             frame,
    output desc_t            frame_desc,
    output logic [511:0]     frame_head,
    output logic             frame_drop,
    input  logic             classified,

    // It has a slot, frame_desc's.
    output logic             holds,

    output logic             busy
);

  typedef enum logic [1:0] {I_ALLOC, I_DATA, I_DROP, I_CLASS} state_t;

  state_t            state_q;
  logic [SLOT_W-1:0] slot_q;
  logic [BEAT_W:0]   beats_q;
  logic [LEN_W-1:0]  len_q;
  logic [2:0]        vport_q;
  logic              drop_q, mid_q;
  logic [511:0]      head_q;

  logic full, take;

  assign full     = beats_q == (BEAT_W + 1)'(SLOT_BEATS);
  assign alloc    = state_q == I_ALLOC && !abort;
  assign wr       = state_q == I_DATA && in_valid && !full;
  assign wr_addr  = {slot_q, beats_q[BEAT_W-1:0]};
  assign in_ready = state_q == I_DROP || (state_q == I_DATA && (full || wr_granted));
  assign take     = in_valid && in_ready;

  assign frame      = state_q == I_CLASS && !abort;
  assign frame_desc = '{slot: slot_q, len: len_q, vport: vport_q};
  assign frame_head = head_q;
  assign frame_drop = drop_q;
  assign holds      = state_q != I_ALLOC;
  // Without a slot, it has nothing to do until an abort is over.
  assign busy       = in_valid ||
                      (state_q == I_ALLOC ? !abort : state_q != I_DATA || beats_q != '0);

  // The next frame's start, in the slot held.
  task automatic restart();
    state_q <= I_DATA;
    beats_q <= '0;
    len_q   <= '0;
  endtask

  // The source is in the middle of a frame.
  always_ff @(posedge clk) begin
    if (abort) mid_q <= 1'b0;
    else if (take) mid_q <= !in_last;
  end

  always_ff @(posedge clk) begin
    if (!rst_n) begin
      state_q <= I_ALLOC;
      beats_q <= '0;
      len_q   <= '0;
    end else if (abort) begin
      if (state_q != I_ALLOC) restart();
    end else begin
      case (state_q)
        I_ALLOC: begin
          if (alloc_granted) begin
            slot_q <= alloc_slot;
            restart();
            if (mid_q) state_q <= I_DROP;
          end
        end

        I_DATA: begin
          if (take && full) begin
            if (in_last) restart();
            else state_q <= I_DROP;
          end else if (take) begin
            if (beats_q == '0) begin
              head_q  <= in_data & ({512{1'b1}} >> (8 * (BEAT - int'(in_bytes))));
              vport_q <= in_vport;
              drop_q  <= in_drop;
            end
            beats_q <= beats_q + 1'b1;
            len_q   <= len_q + LEN_W'(in_bytes);
            if (in_last) state_q <= I_CLASS;
          end
        end

        I_DROP: if (take && in_last) restart();

        I_CLASS: begin
          if (classified) begin
            state_q <= I_ALLOC;
            beats_q <= '0;
            len_q   <= '0;
          end
        end
      endcase
    end
  end

endmodule

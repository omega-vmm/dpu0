// A source's frames into the packet buffer (dpu0_esw): each into a slot, a
// beat as the buffer's write port is granted, then on to be classified. It
// takes a beat a cycle, and so a frame a cycle of a beat each, with a slot
// at hand for the next and one more to spare. A frame longer than a slot is
// dropped.
//
// A slot is the source's from its grant until its frame is classified,
// whatever the source does: an abort, the source's reset, drops the frame
// coming in and keeps its slot for the next, and a frame that came whole
// goes on. rst_n, the eSwitch's reset, may come in the middle of a frame the
// source goes on with: the rest of it is dropped.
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

    // The slots it has: that of the frame to classify, that of the frame
    // coming in or next, and the spare.
    output logic [INGRESS_SLOTS-1:0]             holds,
    output logic [INGRESS_SLOTS-1:0][SLOT_W-1:0] slots,

    output logic             busy
);

  // The first beat's: the vport, whether to drop, and the beat itself, zero
  // past the frame's end.
  typedef struct packed {
    logic [2:0]   vport;
    logic         drop;
    logic [511:0] head;
  } first_t;

  logic              slot_valid_q, spare_valid_q, frame_q;
  logic [SLOT_W-1:0] slot_q, spare_q;
  logic [BEAT_W:0]   beats_q;
  logic [LEN_W-1:0]  len_q, len;
  first_t            first_q, first;
  desc_t             desc_q;
  logic [511:0]      head_q;
  logic              drop_q;

  // The rest of the frame coming in is dropped; and the source is in the
  // middle of a frame, after this cycle.
  logic skip_q, mid_q, mid;
  logic full, take, done;

  assign full     = beats_q == (BEAT_W + 1)'(SLOT_BEATS);
  // A frame's last beat waits for the one before to be classified.
  assign wr       = in_valid && slot_valid_q && !skip_q && !full && !abort &&
                    (!in_last || !frame_q || classified);
  assign wr_addr  = {slot_q, beats_q[BEAT_W-1:0]};
  assign in_ready = skip_q || full || wr_granted;
  assign take     = in_valid && in_ready;
  assign done     = wr_granted && in_last;
  assign mid      = !abort && (take ? !in_last : mid_q);

  assign len = len_q + LEN_W'(in_bytes);
  always_comb begin
    first = first_q;
    if (beats_q == '0) begin
      first.vport = in_vport;
      first.drop  = in_drop;
      first.head  = in_data & ({512{1'b1}} >> (8 * (BEAT - int'(in_bytes))));
    end
  end

  assign alloc      = !spare_valid_q && rst_n;
  assign frame      = frame_q;
  assign frame_desc = desc_q;
  assign frame_head = head_q;
  assign frame_drop = drop_q;
  assign holds      = {spare_valid_q, slot_valid_q, frame_q};
  assign slots      = {spare_q, slot_q, desc_q.slot};
  // There is always a slot to be granted, so it waits for none for long.
  assign busy       = rst_n && (in_valid || frame_q || beats_q != '0 || skip_q && mid_q ||
                                !slot_valid_q || !spare_valid_q);

  always_ff @(posedge clk) begin
    mid_q <= mid;
    if (wr_granted) first_q <= first;
    if (done) begin
      desc_q <= '{slot: slot_q, len: len, vport: first.vport};
      head_q <= first.head;
      drop_q <= first.drop;
    end

    if (!rst_n) begin
      slot_valid_q  <= 1'b0;
      spare_valid_q <= 1'b0;
      frame_q       <= 1'b0;
      beats_q       <= '0;
      len_q         <= '0;
      skip_q        <= mid;
    end else begin
      // The next frame's slot, once this one's goes on with it, is the
      // spare, or the one granted now if there is none.
      if (done || !slot_valid_q) begin
        slot_q        <= spare_valid_q ? spare_q : alloc_slot;
        slot_valid_q  <= spare_valid_q || alloc_granted;
        spare_valid_q <= 1'b0;
      end else if (alloc_granted) begin
        spare_q       <= alloc_slot;
        spare_valid_q <= 1'b1;
      end

      if (done) frame_q <= 1'b1;
      else if (classified) frame_q <= 1'b0;

      if (abort || take && in_last) begin
        beats_q <= '0;
        len_q   <= '0;
        skip_q  <= 1'b0;
      end else if (take && full) begin
        beats_q <= '0;
        len_q   <= '0;
        skip_q  <= 1'b1;
      end else if (wr_granted) begin
        beats_q <= beats_q + 1'b1;
        len_q   <= len;
      end
    end
  end

endmodule

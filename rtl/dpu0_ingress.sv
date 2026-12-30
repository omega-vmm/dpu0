// A source's frames into the packet buffer (dpu0_esw): each into a slot, a
// beat as the buffer's write port is granted, then on to be classified. It
// takes a beat a cycle, and so a frame a cycle of a beat each, with a slot
// at hand for the next and one more to spare. Two frames may wait to be
// classified, and two beats to be written, so that whether a beat is taken
// does not hang, in its cycle, on whether one is. A frame longer than a slot
// is dropped.
//
// So a frame may be classified before its last beats are written, but not read:
// they wait for two grants at most, each of the N sources' turns and what
// edited frames take of the port, and the classifier takes longer (dpu0_esw
// asserts it).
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

    // The next beat to write, until wr_granted; and its bank, one bit set.
    output logic             wr,
    input  logic             wr_granted,
    output logic [BUF_W-1:0] wr_addr,
    output logic [BANKS-1:0] wr_bank,
    output logic [511:0]     wr_data,

    // The frame to classify: where it is, its first beat, and whether it is
    // to be dropped, as in_drop said with its first beat.
    output logic             frame,
    output desc_t            frame_desc,
    output logic [511:0]     frame_head,
    output logic             frame_drop,
    input  logic             classified,

    // The slots it has: those of the frame to classify and the one behind
    // it, that of the frame coming in or next, and the spare.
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

  // A frame to classify, and the one behind it.
  typedef struct packed {
    desc_t        desc;
    logic         drop;
    logic [511:0] head;
  } waiting_t;

  waiting_t wait_q, behind_q, came;
  logic     behind_valid_q;
  // Its inverse, to say whether a beat is taken: the first drives those wide
  // registers, too many pins for this to share, and synthesis would make one
  // register of two that are the same.
  logic     behind_room_q;

  // The rest of the frame coming in is dropped; and the source is in the
  // middle of a frame, after this cycle.
  logic skip_q, mid_q, mid;
  logic full, take, accept, done;

  // The beat to write next, and the one behind it.
  typedef struct packed {
    logic [BANKS-1:0] bank;
    logic [BUF_W-1:0] addr;
    logic [511:0]     data;
  } write_t;

  write_t           write_q, write_behind_q, beat;
  logic             write_valid_q, write_room_q;
  logic [BANKS-1:0] bank_q;  // of the beat coming in

  assign beat    = '{bank: bank_q, addr: {slot_q, beats_q[BEAT_W-1:0]}, data: in_data};
  assign wr      = write_valid_q;
  assign wr_addr = write_q.addr;
  assign wr_bank = write_q.bank;
  assign wr_data = write_q.data;

  always_ff @(posedge clk) begin
    if (write_room_q) write_behind_q <= beat;
    if (!write_valid_q || wr_granted) write_q <= write_room_q ? beat : write_behind_q;
    if (!rst_n) begin
      write_valid_q <= 1'b0;
      write_room_q  <= 1'b1;
    end else if (!write_valid_q || wr_granted) begin
      write_valid_q <= !write_room_q || accept;
      write_room_q  <= 1'b1;
    end else if (accept) begin
      write_room_q  <= 1'b0;
    end
  end

  assign full     = beats_q[BEAT_W];
  // A frame's last beat waits for a place behind the frame to classify.
  assign accept   = in_valid && write_room_q && slot_valid_q && !skip_q && !full && !abort &&
                    (!in_last || behind_room_q);
  assign in_ready = skip_q || full || accept;
  assign take     = in_valid && in_ready;
  assign done     = accept && in_last;
  assign mid      = !abort && (take ? !in_last : mid_q);

  // The bank of a slot's first beat; each beat after is in the next.
  function automatic logic [BANKS-1:0] first_bank(logic [SLOT_W-1:0] slot);
    return BANKS'(1) << (int'(slot) % BANKS);
  endfunction

  assign len = len_q + LEN_W'(in_bytes);
  always_comb begin
    first = first_q;
    if (beats_q == '0) begin
      first.vport = in_vport;
      first.drop  = in_drop;
      first.head  = in_data & ({512{1'b1}} >> (8 * (BEAT - int'(in_bytes))));
    end
  end

  assign came = '{
      desc: '{slot: slot_q, len: len, vport: first.vport},
      drop: first.drop,
      head: first.head
  };

  assign alloc      = !spare_valid_q && rst_n;
  assign frame      = frame_q;
  assign frame_desc = wait_q.desc;
  assign frame_head = wait_q.head;
  assign frame_drop = wait_q.drop;
  assign holds      = {spare_valid_q, slot_valid_q, behind_valid_q, frame_q};
  assign slots      = {spare_q, slot_q, behind_q.desc.slot, wait_q.desc.slot};
  // There is always a slot to be granted, so it waits for none for long.
  assign busy       = rst_n && (in_valid || write_valid_q || frame_q || beats_q != '0 || skip_q && mid_q ||
                                !slot_valid_q || !spare_valid_q);

  always_ff @(posedge clk) begin
    mid_q <= mid;
    // Until the first beat is taken, whatever is there: not to wait on the
    // grant.
    first_q <= first;
    if (!behind_valid_q) behind_q <= came;
    if (!frame_q || classified) wait_q <= behind_valid_q ? behind_q : came;

    if (!rst_n) begin
      slot_valid_q   <= 1'b0;
      spare_valid_q  <= 1'b0;
      frame_q        <= 1'b0;
      behind_valid_q <= 1'b0;
      behind_room_q  <= 1'b1;
      beats_q        <= '0;
      len_q          <= '0;
      skip_q         <= mid;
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

      if (done || !slot_valid_q) bank_q <= first_bank(spare_valid_q ? spare_q : alloc_slot);
      else if (abort || take && (in_last || full)) bank_q <= first_bank(slot_q);
      else if (accept) bank_q <= bank_q << 1 | bank_q >> (BANKS - 1);

      if (!frame_q || classified) begin
        frame_q        <= behind_valid_q || done;
        behind_valid_q <= 1'b0;
        behind_room_q  <= 1'b1;
      end else if (done) begin
        behind_valid_q <= 1'b1;
        behind_room_q  <= 1'b0;
      end

      if (abort || take && in_last) begin
        beats_q <= '0;
        len_q   <= '0;
        skip_q  <= 1'b0;
      end else if (take && full) begin
        beats_q <= '0;
        len_q   <= '0;
        skip_q  <= 1'b1;
      end else if (accept) begin
        beats_q <= beats_q + 1'b1;
        len_q   <= len;
      end
    end
  end

endmodule

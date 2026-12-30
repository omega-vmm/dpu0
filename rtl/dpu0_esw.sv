// The eSwitch. Vport 0 is the uplink, eth_*; vport 1 + f is the host's
// function f, host_*. The CPU port, cpu_*, is the eSwitch manager's, each
// of its frames tagged with a vport on cpu_*_tag, in the tag's low 16 bits.
//
// Each frame from the uplink, the host or the CPU port goes into the packet
// buffer, a slot each, through the source's dpu0_ingress, and then to the
// classifier (dpu0_classify), which has its destinations: those of the rule
// it takes in the flow table, or its entry in the exact table,
// both written by the eSwitch manager's commands (dpu0_ctrl). One without a
// rule, as on a BlueField's slow path, goes to the CPU port as a packet-in
// tagged with its vport. A packet-out from the CPU port goes to the vport
// its tag names, or is dropped if there is none. Each vport and the CPU port has a
// queue, and a copy for a full one is dropped. The copies of a frame share
// its slot, which counts the queues and egresses it is still for; each
// destination's dpu0_egress takes its frames out, the host's functions in
// turn, each as it has room. A reset of the DPU's link loses every frame
// here: the host's functions drop one it cuts off, to them or from them, but
// on the uplink its start runs into the next, and its rest is a frame.
module dpu0_esw
  import dpu0_pkg::*;
#(
    parameter int VPORTS
) (
    input  logic                   clk,
    input  logic                   rst_n,
    input  logic                   ecpf_rst_n,

    input  logic                   eth_rx_valid,
    input  logic                   eth_rx_last,
    input  logic [6:0]             eth_rx_bytes,
    input  logic [511:0]           eth_rx_data,
    output logic                   eth_rx_ready,
    output logic                   eth_tx_valid,
    output logic                   eth_tx_last,
    output logic [6:0]             eth_tx_bytes,
    output logic [511:0]           eth_tx_data,

    output logic                   host_rx_valid,
    output logic                   host_rx_last,
    output logic [6:0]             host_rx_bytes,
    output logic [511:0]           host_rx_data,
    output pcie_pkg::fn_t          host_rx_fn,
    input  logic [VPORTS-2:0]      host_rx_room,
    input  logic                   host_tx_valid,
    input  logic                   host_tx_last,
    input  logic [6:0]             host_tx_bytes,
    input  logic [511:0]           host_tx_data,
    input  pcie_pkg::fn_t          host_tx_fn,
    output logic                   host_tx_ready,

    output logic                   cpu_rx_valid,
    output logic                   cpu_rx_last,
    output logic [6:0]             cpu_rx_bytes,
    output logic [511:0]           cpu_rx_data,
    output logic [31:0]            cpu_rx_tag,
    input  logic                   cpu_rx_room,
    input  logic                   cpu_tx_valid,
    input  logic                   cpu_tx_last,
    input  logic [6:0]             cpu_tx_bytes,
    input  logic [511:0]           cpu_tx_data,
    input  logic [31:0]            cpu_tx_tag,
    output logic                   cpu_tx_ready,

    // The eSwitch manager's commands to the tables (dpu0_ctrl), their
    // results, and the tables' reset.
    input  logic                   table_rst,
    input  cmd_t                   cmd,
    output cmd_result_t            cmd_result,

    // The exact table in the memory of the DPU's OS (dpu0_flows).
    output logic                   flows_on,
    output logic                   flows_active,
    output logic [31:0]            flows_lost,
    output logic                   flows_arvalid,
    input  logic                   flows_arready,
    output logic [63:0]            flows_araddr,
    output logic [7:0]             flows_arlen,
    input  logic                   flows_rvalid,
    input  logic [511:0]           flows_rdata,
    input  logic                   flows_rerr,
    input  logic                   flows_rlast,
    output logic                   flows_wvalid,
    input  logic                   flows_wready,
    output logic [63:0]            flows_waddr,
    output logic [511:0]           flows_wdata,
    output logic [63:0]            flows_wstrb,
    input  logic                   flows_bvalid,

    output logic                   busy
);

  // Sources, and destinations, each a dpu0_ingress or a dpu0_egress.
  localparam int UPLINK = 0, HOST = 1, CPU = 2, N = 3;
  localparam int HOST_NF = VPORTS - 1;
  // The queues: vport v's is v, the CPU port's VPORTS.
  localparam int NQUEUES = VPORTS + 1;
  localparam int Q_CPU   = VPORTS;
  localparam int QP_W    = $clog2(QDEPTH);

  localparam int BANK_W = BANKS > 1 ? $clog2(BANKS) : 1;
  localparam int WORDS  = SLOTS * SLOT_BEATS / BANKS;
  localparam int WORD_W = $clog2(WORDS);

  // Where in the packet buffer a slot's beat is: its bank, and its word there.
  function automatic logic [BANK_W-1:0] bank(input logic [BUF_W-1:0] addr);
    return BANK_W'((int'(addr[BUF_W-1:BEAT_W]) + int'(addr[BEAT_W-1:0])) % BANKS);
  endfunction

  function automatic logic [WORD_W-1:0] word(input logic [BUF_W-1:0] addr);
    return WORD_W'(addr >> $clog2(BANKS));
  endfunction

  // The ingresses.
  logic [N-1:0]              in_valid, in_last, in_ready, in_drop, abort;
  logic [N-1:0][6:0]         in_bytes;
  logic [N-1:0][511:0]       in_data, head;
  logic [N-1:0][2:0]         in_vport;
  logic [N-1:0]              alloc, alloc_granted, wr, wr_granted, frame, frame_drop;
  logic [N-1:0]              classified, in_busy;
  logic [N-1:0][INGRESS_SLOTS-1:0]             in_holds;
  logic [N-1:0][INGRESS_SLOTS-1:0][SLOT_W-1:0] in_slots;
  logic [N-1:0][BUF_W-1:0]   wr_addr;
  logic [N-1:0][BANKS-1:0]   wr_bank;
  logic [N-1:0][511:0]       wr_data;
  desc_t                     frame_desc[N];
  logic [SLOT_W-1:0]         alloc_slot;

  assign in_valid[UPLINK] = eth_rx_valid;
  assign in_last[UPLINK]  = eth_rx_last;
  assign in_bytes[UPLINK] = eth_rx_bytes;
  assign in_data[UPLINK]  = eth_rx_data;
  assign in_vport[UPLINK] = 3'd0;
  assign in_drop[UPLINK]  = 1'b0;
  assign abort[UPLINK]    = !ecpf_rst_n;
  assign eth_rx_ready     = in_ready[UPLINK];

  assign in_valid[HOST] = host_tx_valid;
  assign in_last[HOST]  = host_tx_last;
  assign in_bytes[HOST] = host_tx_bytes;
  assign in_data[HOST]  = host_tx_data;
  assign in_vport[HOST] = host_tx_fn + 3'd1;
  assign in_drop[HOST]  = 1'b0;
  assign abort[HOST]    = !rst_n;
  assign host_tx_ready  = in_ready[HOST];

  assign in_valid[CPU] = cpu_tx_valid;
  assign in_last[CPU]  = cpu_tx_last;
  assign in_bytes[CPU] = cpu_tx_bytes;
  assign in_data[CPU]  = cpu_tx_data;
  assign in_vport[CPU] = cpu_tx_tag[2:0];
  assign in_drop[CPU]  = cpu_tx_tag >= 32'(VPORTS);
  assign abort[CPU]    = !ecpf_rst_n;
  assign cpu_tx_ready  = in_ready[CPU];

  for (genvar s = 0; s < N; s++) begin : g_in
    dpu0_ingress u_in (
        .clk,
        .rst_n        (ecpf_rst_n),
        .abort        (abort[s]),
        .in_valid     (in_valid[s]),
        .in_last      (in_last[s]),
        .in_bytes     (in_bytes[s]),
        .in_data      (in_data[s]),
        .in_vport     (in_vport[s]),
        .in_drop      (in_drop[s]),
        .in_ready     (in_ready[s]),
        .alloc        (alloc[s]),
        .alloc_granted(alloc_granted[s]),
        .alloc_slot,
        .wr           (wr[s]),
        .wr_granted   (wr_granted[s]),
        .wr_addr      (wr_addr[s]),
        .wr_bank      (wr_bank[s]),
        .wr_data      (wr_data[s]),
        .frame        (frame[s]),
        .frame_desc   (frame_desc[s]),
        .frame_head   (head[s]),
        .frame_drop   (frame_drop[s]),
        .classified   (classified[s]),
        .holds        (in_holds[s]),
        .slots        (in_slots[s]),
        .busy         (in_busy[s])
    );
  end

  // The free slots, that at hand granted to an ingress at a time.
  logic             slot_valid;
  logic [SLOTS-1:0] give, free_slots;

  dpu0_slots u_slots (
      .clk,
      .rst_n(ecpf_rst_n),
      .valid(slot_valid),
      .slot (alloc_slot),
      .take (alloc_granted != '0),
      .give,
      .free (free_slots)
  );

  rr_arb #(
      .N(N)
  ) u_alloc (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (alloc & {N{slot_valid}}),
      .grant(alloc_granted)
  );

  // The packet buffer: each bank's write port to the classifier, for the first
  // beat of a frame that it has edited, or else to an ingress in turn, whose
  // beat is written the cycle after, long before its frame is read; and its
  // read port to an egress, whose beat it has the cycle after.
  logic [N-1:0]             rd, rd_granted;
  logic [N-1:0][BUF_W-1:0]  rd_addr;
  logic [BANKS-1:0][N-1:0]  bank_wr, bank_rd;
  logic [BANKS-1:0][511:0]  bank_rdata;
  logic [N-1:0][BANK_W-1:0] rd_bank_q;
  logic [N-1:0][511:0]      rd_data;
  logic [N-1:0][511:0]      wr_data_q;
  logic                     edit_wr;
  logic [SLOT_W-1:0]        edit_slot;
  logic [511:0]             edit_data, edit_data_q;
  logic [BUF_W-1:0]         edit_addr;

  assign edit_addr = {edit_slot, BEAT_W'(0)};

  always_ff @(posedge clk) begin
    wr_data_q   <= wr_data;
    edit_data_q <= edit_data;
  end

  for (genvar b = 0; b < BANKS; b++) begin : g_bank
    logic [N-1:0]      wr_req, rd_req;
    logic [N-1:0]      bank_wr_q;
    logic [WORD_W-1:0] waddr, waddr_q, raddr;
    logic [511:0]      wdata;
    logic              edit_now, edit_now_q;

    assign edit_now = edit_wr && bank(edit_addr) == BANK_W'(b);

    for (genvar i = 0; i < N; i++) begin : g_req
      assign wr_req[i] = wr[i] && wr_bank[i][b] && !edit_now;
      assign rd_req[i] = rd[i] && bank(rd_addr[i]) == BANK_W'(b);
    end

    rr_arb #(
        .N(N)
    ) u_wr (
        .clk,
        .rst_n(ecpf_rst_n),
        .req  (wr_req),
        .grant(bank_wr[b])
    );

    rr_arb #(
        .N(N)
    ) u_rd (
        .clk,
        .rst_n(ecpf_rst_n),
        .req  (rd_req),
        .grant(bank_rd[b])
    );

    always_comb begin
      waddr = {WORD_W{edit_now}} & word(edit_addr);
      wdata = {512{edit_now_q}} & edit_data_q;
      raddr = '0;
      for (int i = 0; i < N; i++) begin
        waddr |= {WORD_W{bank_wr[b][i]}} & word(wr_addr[i]);
        wdata |= {512{bank_wr_q[i]}} & wr_data_q[i];
        raddr |= {WORD_W{bank_rd[b][i]}} & word(rd_addr[i]);
      end
    end

    always_ff @(posedge clk) begin
      bank_wr_q <= bank_wr[b] & {N{ecpf_rst_n}};
      waddr_q   <= waddr;
      edit_now_q <= edit_now && ecpf_rst_n;
    end

    sdpram #(
        .WORDS(WORDS),
        .W    (512)
    ) u_buf (
        .clk,
        .we   (bank_wr_q != '0 || edit_now_q),
        .waddr(waddr_q),
        .wdata,
        .re   (bank_rd[b] != '0),
        .raddr,
        .rdata(bank_rdata[b])
    );
  end

  always_comb begin
    wr_granted = '0;
    rd_granted = '0;
    for (int b = 0; b < BANKS; b++) begin
      wr_granted |= bank_wr[b];
      rd_granted |= bank_rd[b];
    end
  end

  for (genvar e = 0; e < N; e++) begin : g_rd_data
    always_ff @(posedge clk) if (rd_granted[e]) rd_bank_q[e] <= bank(rd_addr[e]);
    assign rd_data[e] = bank_rdata[rd_bank_q[e]];
  end

  // The classifier, a frame from each ingress in turn, or one that was parked,
  // before those.
  logic         take, class_busy;
  desc_t        cd, d;
  logic [511:0] ch;
  flows_in_t    flows_in;
  flows_out_t   flows_out;
  logic         back_valid, back, flows_busy;
  desc_t        back_desc;
  logic [511:0] back_head;
  logic [PARK_W-1:0]             back_park;
  logic [PARK-1:0]               park_holds;
  logic [PARK-1:0][SLOT_W-1:0]   park_slots;

  assign back     = back_valid && take;
  assign flows_on = flows_out.on;

  rr_arb #(
      .N(N)
  ) u_class (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (frame & {N{take && !back_valid}}),
      .grant(classified)
  );

  always_comb begin
    cd = {$bits(desc_t) {back}} & back_desc;
    ch = {512{back}} & back_head;
    for (int s = 0; s < N; s++) begin
      cd |= {$bits(desc_t) {classified[s]}} & frame_desc[s];
      ch |= {512{classified[s]}} & head[s];
    end
  end

  // A frame classified, d, and the queues it goes to: those of its
  // destinations with room, or none, its slot freed.
  logic                                routing, class_free;
  logic [NQUEUES-1:0]                  dest, enq;
  logic [QP_W:0]                       count[NQUEUES];
  logic [CLASS_STAGES-1:0]             class_holds;
  logic [CLASS_STAGES-1:0][SLOT_W-1:0] class_slots;

  dpu0_classify #(
      .VPORTS(VPORTS)
  ) u_classify (
      .clk,
      .rst_n     (ecpf_rst_n),
      .take,
      .valid     (classified != '0 || back),
      .desc      (cd),
      .head      (ch),
      .packet_out(classified[CPU]),
      .drop      ((classified & frame_drop) != '0),
      .back,
      .back_park,
      .flows_in,
      .flows_out,
      .edit_wr,
      .edit_slot,
      .edit_data,
      .dest_valid(routing),
      .dest_desc (d),
      .dest,
      .table_rst,
      .cmd,
      .cmd_result,
      .holds     (class_holds),
      .slots     (class_slots),
      .busy      (class_busy)
  );

  dpu0_flows u_flows (
      .clk,
      .rst_n     (ecpf_rst_n),
      .table_rst,
      .in        (flows_in),
      .out       (flows_out),
      .back_valid,
      .back_taken(back),
      .back_desc,
      .back_head,
      .back_park,
      .ar_valid  (flows_arvalid),
      .ar_ready  (flows_arready),
      .ar_addr   (flows_araddr),
      .ar_len    (flows_arlen),
      .r_valid   (flows_rvalid),
      .r_data    (flows_rdata),
      .r_err     (flows_rerr),
      .r_last    (flows_rlast),
      .w_valid   (flows_wvalid),
      .w_ready   (flows_wready),
      .w_addr    (flows_waddr),
      .w_data    (flows_wdata),
      .w_strb    (flows_wstrb),
      .b_valid   (flows_bvalid),
      .holds     (park_holds),
      .slots     (park_slots),
      .lost      (flows_lost),
      .active    (flows_active),
      .busy      (flows_busy)
  );

  for (genvar q = 0; q < NQUEUES; q++) begin : g_enq
    assign enq[q] = routing && dest[q] && count[q] != (QP_W + 1)'(QDEPTH);
  end
  assign class_free = routing && enq == '0;

  // Each slot's references: the queues and egresses its frame is still for.
  logic [$clog2(NQUEUES+1)-1:0] refs_q[SLOTS];

  // The egresses, the uplink's, the host's and the CPU port's, and the
  // queues each takes from: the uplink's, the host's functions', the CPU
  // port's.
  logic [NQUEUES-1:0] q_valid, pop;
  desc_t              q_desc[NQUEUES];

  for (genvar q = 0; q < NQUEUES; q++) begin : g_q
    fifo #(
        .T    (desc_t),
        .DEPTH(QDEPTH)
    ) u_q (
        .clk,
        .rst_n(ecpf_rst_n),
        .push (enq[q]),
        .wdata(d),
        .pop  (pop[q]),
        .head (q_desc[q]),
        .count(count[q])
    );

    assign q_valid[q] = count[q] != '0;
  end

  desc_t uplink_desc[1], host_desc[HOST_NF], cpu_desc[1];

  assign uplink_desc[0] = q_desc[0];
  assign cpu_desc[0]    = q_desc[Q_CPU];
  for (genvar f = 0; f < HOST_NF; f++) begin : g_host_q
    assign host_desc[f] = q_desc[1+f];
  end

  logic [N-1:0]             free, free_q, e_busy;
  logic [N-1:0][SLOT_W-1:0] free_slot, free_slot_q;
  logic [2:0]               uplink_vport, host_vport;
  logic [1:0]               host_q;
  logic [0:0]               uplink_q, cpu_q;
  logic [2:0]               cpu_vport;

  dpu0_egress #(
      .NQ(1)
  ) u_uplink (
      .clk,
      .rst_n     (ecpf_rst_n),
      .q_valid   (q_valid[0]),
      .q_desc    (uplink_desc),
      .room      (1'b1),
      .pop       (pop[0]),
      .rd        (rd[UPLINK]),
      .rd_granted(rd_granted[UPLINK]),
      .rd_addr   (rd_addr[UPLINK]),
      .rd_data   (rd_data[UPLINK]),
      .free      (free[UPLINK]),
      .free_slot (free_slot[UPLINK]),
      .out_valid (eth_tx_valid),
      .out_last  (eth_tx_last),
      .out_bytes (eth_tx_bytes),
      .out_data  (eth_tx_data),
      .out_q     (uplink_q),
      .out_vport (uplink_vport),
      .busy      (e_busy[UPLINK])
  );

  dpu0_egress #(
      .NQ(HOST_NF)
  ) u_host (
      .clk,
      .rst_n     (ecpf_rst_n),
      .q_valid   (q_valid[HOST_NF:1]),
      .q_desc    (host_desc),
      .room      (host_rx_room),
      .pop       (pop[HOST_NF:1]),
      .rd        (rd[HOST]),
      .rd_granted(rd_granted[HOST]),
      .rd_addr   (rd_addr[HOST]),
      .rd_data   (rd_data[HOST]),
      .free      (free[HOST]),
      .free_slot (free_slot[HOST]),
      .out_valid (host_rx_valid),
      .out_last  (host_rx_last),
      .out_bytes (host_rx_bytes),
      .out_data  (host_rx_data),
      .out_q     (host_q),
      .out_vport (host_vport),
      .busy      (e_busy[HOST])
  );

  dpu0_egress #(
      .NQ(1)
  ) u_cpu (
      .clk,
      .rst_n     (ecpf_rst_n),
      .q_valid   (q_valid[Q_CPU]),
      .q_desc    (cpu_desc),
      .room      (cpu_rx_room),
      .pop       (pop[Q_CPU]),
      .rd        (rd[CPU]),
      .rd_granted(rd_granted[CPU]),
      .rd_addr   (rd_addr[CPU]),
      .rd_data   (rd_data[CPU]),
      .free      (free[CPU]),
      .free_slot (free_slot[CPU]),
      .out_valid (cpu_rx_valid),
      .out_last  (cpu_rx_last),
      .out_bytes (cpu_rx_bytes),
      .out_data  (cpu_rx_data),
      .out_q     (cpu_q),
      .out_vport (cpu_vport),
      .busy      (e_busy[CPU])
  );

  assign host_rx_fn = pcie_pkg::fn_t'(host_q);
  assign cpu_rx_tag = 32'(cpu_vport);

  logic [$clog2(NQUEUES+1)-1:0] freed[SLOTS];

  // Slots are given back the cycle after their last egress has read them, or
  // by the classifier for a frame to nowhere.
  always_comb begin
    give = '0;
    if (class_free) give[d.slot] = 1'b1;
    for (int i = 0; i < SLOTS; i++) if (freed[i] != '0 && refs_q[i] == freed[i]) give[i] = 1'b1;
  end

  always_comb begin
    for (int i = 0; i < SLOTS; i++) begin
      freed[i] = '0;
      for (int e = 0; e < N; e++) if (free_q[e] && free_slot_q[e] == SLOT_W'(i)) freed[i] += 1'b1;
    end
  end

  always_ff @(posedge clk) begin
    free_q      <= free & {N{ecpf_rst_n}};
    free_slot_q <= free_slot;
    for (int i = 0; i < SLOTS; i++) refs_q[i] <= refs_q[i] - freed[i];
    if (routing) refs_q[d.slot] <= $bits(refs_q[0])'($countones(enq));
  end

  assign busy = in_busy != '0 || class_busy || flows_busy || e_busy != '0;

  if (1 << SLOT_W != SLOTS || 1 << QP_W != QDEPTH || 1 << IDX_W != ENTRIES ||
      BANKS > SLOT_BEATS || SLOT_BEATS % BANKS != 0) begin : g_check_sizes
    $error("SLOTS, QDEPTH, ENTRIES and BANKS are powers of two, BANKS up to %0d", SLOT_BEATS);
  end
  // An egress may have the slot it let go last, and its next frame's.
  if (NQUEUES * QDEPTH + N * INGRESS_SLOTS + CLASS_STAGES + PARK + 2 * N > SLOTS) begin : g_check
    $error("frames may have no slot: SLOTS is %0d", SLOTS);
  end

`ifndef SYNTHESIS
  always_ff @(posedge clk) begin
    for (int i = 0; i < N; i++) begin
      assert (!ecpf_rst_n || !wr[i] || wr_bank[i] == BANKS'(1) << bank(wr_addr[i]))
      else $error("ingress %0d writes to the wrong bank", i);
    end
  end

  // A slot is not read while beats wait to be written to it, or are now.
  for (genvar i = 0; i < N; i++) begin : g_written
    logic [SLOT_W-1:0] now_q;
    logic              now_valid_q;

    always_ff @(posedge clk) begin
      now_valid_q <= ecpf_rst_n && wr_granted[i];
      now_q       <= wr_addr[i][BUF_W-1:BEAT_W];
      for (int e = 0; e < N; e++) begin
        assert (!ecpf_rst_n || !rd[e] ||
                !(wr[i] && wr_addr[i][BUF_W-1:BEAT_W] == rd_addr[e][BUF_W-1:BEAT_W]) &&
                !(!g_in[i].u_in.write_room_q &&
                  g_in[i].u_in.write_behind_q.addr[BUF_W-1:BEAT_W] == rd_addr[e][BUF_W-1:BEAT_W]) &&
                !(now_valid_q && now_q == rd_addr[e][BUF_W-1:BEAT_W]))
        else $error("egress %0d reads a slot ingress %0d is writing", e, i);
      end
    end
  end

  // The frames for which each queue holds each slot.
  logic [SLOTS-1:0] queued[NQUEUES];

  for (genvar q = 0; q < NQUEUES; q++) begin : g_queued
    always_comb begin
      queued[q] = '0;
      for (int i = 0; i < QDEPTH; i++) begin
        if (i < int'(count[q])) queued[q][g_q[q].u_q.mem_q[QP_W'(int'(g_q[q].u_q.rd_q)+i)].slot] = 1'b1;
      end
    end
  end

  dpu0_esw_check #(
      .N      (N),
      .NQUEUES(NQUEUES)
  ) u_check (
      .clk,
      .rst_n     (ecpf_rst_n),
      .free      (free_slots),
      .in_holds,
      .in_slots,
      .class_holds,
      .class_slots,
      .park_holds,
      .park_slots,
      .queued,
      .count,
      .reads     (rd),
      .rd_addr,
      .freeing   (free_q),
      .free_slot (free_slot_q),
      .refs      (refs_q)
  );
`else
  logic unused_holds;
  assign unused_holds = ^{in_holds, in_slots, free_slots, class_holds, class_slots, park_holds, park_slots};
`endif

  logic unused;
  assign unused = ^{uplink_q, uplink_vport, host_vport, cpu_q};

endmodule

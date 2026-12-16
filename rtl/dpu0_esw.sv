// The eSwitch. Vport 0 is the uplink, eth_*; vport 1 + f is the host's
// function f, host_*. The CPU port, cpu_*, is the eSwitch manager's, each
// of its frames tagged with a vport on cpu_*_tag, in the tag's low 16 bits.
//
// Each frame from the uplink, the host or the CPU port goes into the packet
// buffer, a slot each, through the source's dpu0_ingress, and then is
// classified, one at a time. One from the uplink or the host is looked up
// in the flow table (dpu0_table): a rule forwards it to a vport or drops
// it, and a miss, as a BlueField's slow path, goes to the CPU port as a
// packet-in tagged with its vport. A packet-out from the CPU port goes to
// the vport its tag names, or is dropped if there is none. Each vport and
// the CPU port has a queue, and a frame for a full one is dropped; each
// destination's dpu0_egress takes its frames out, the host's functions in
// turn, each as it has room. A link reset in the middle of a frame leaves
// its start to run into the next frame to the same place.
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
    output logic [2:0]             host_rx_fn,
    input  logic [VPORTS-2:0]      host_rx_room,
    input  logic                   host_tx_valid,
    input  logic                   host_tx_last,
    input  logic [6:0]             host_tx_bytes,
    input  logic [511:0]           host_tx_data,
    input  logic [2:0]             host_tx_fn,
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

    // The flow table's registers, the eSwitch manager's, and their reset.
    input  logic                   table_rst,
    input  logic                   table_req,
    input  logic                   table_req_is_wr,
    input  logic [6:0]             table_addr,
    input  logic [31:0]            table_wr_data,
    input  logic [31:0]            table_wr_biten,
    output logic                   table_rd_ack,
    output logic [31:0]            table_rd_data,
    output logic                   table_wr_ack,

    output logic                   busy
);

  // Sources, and destinations, each a dpu0_ingress or a dpu0_egress.
  localparam int UPLINK = 0, HOST = 1, CPU = 2, N = 3;
  localparam int HOST_NF = VPORTS - 1;
  // The queues: vport v's is v, the CPU port's VPORTS.
  localparam int NQUEUES = VPORTS + 1;
  localparam int Q_CPU   = VPORTS;
  localparam int QP_W    = $clog2(QDEPTH);

  logic                 we, re;
  logic [BUF_W-1:0]     waddr, raddr;
  logic [511:0]         wdata, rdata;

  sdpram #(
      .WORDS(SLOTS * SLOT_BEATS),
      .W    (512)
  ) u_buf (
      .clk,
      .we,
      .waddr,
      .wdata,
      .re,
      .raddr,
      .rdata
  );

  // The ingresses.
  logic [N-1:0]              in_valid, in_last, in_ready, in_drop, abort;
  logic [N-1:0][6:0]         in_bytes;
  logic [N-1:0][511:0]       in_data, head;
  logic [N-1:0][2:0]         in_vport;
  logic [N-1:0]              alloc, alloc_granted, wr, wr_granted, frame, frame_drop;
  logic [N-1:0]              classified, in_busy;
  logic [N-1:0][BUF_W-1:0]   wr_addr;
  desc_t                     frame_desc[N];
  logic [SLOT_W-1:0]         alloc_slot;

  assign in_valid[UPLINK] = eth_rx_valid;
  assign in_last[UPLINK]  = eth_rx_last;
  assign in_bytes[UPLINK] = eth_rx_bytes;
  assign in_data[UPLINK]  = eth_rx_data;
  assign in_vport[UPLINK] = 3'd0;
  assign in_drop[UPLINK]  = 1'b0;
  assign abort[UPLINK]    = 1'b0;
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
  assign abort[CPU]    = 1'b0;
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
        .frame        (frame[s]),
        .frame_desc   (frame_desc[s]),
        .frame_head   (head[s]),
        .frame_drop   (frame_drop[s]),
        .classified   (classified[s]),
        .busy         (in_busy[s])
    );
  end

  // The free slots, the lowest of them granted to an ingress at a time.
  logic [SLOTS-1:0] free_q;

  always_comb begin
    alloc_slot = '0;
    for (int i = SLOTS - 1; i >= 0; i--) if (free_q[i]) alloc_slot = SLOT_W'(i);
  end

  dpu0_arb #(
      .N(N)
  ) u_alloc (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (alloc & {N{free_q != '0}}),
      .grant(alloc_granted)
  );

  dpu0_arb #(
      .N(N)
  ) u_wr (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (wr),
      .grant(wr_granted)
  );

  always_comb begin
    we    = wr_granted != '0;
    waddr = '0;
    wdata = '0;
    for (int s = 0; s < N; s++) begin
      if (wr_granted[s]) begin
        waddr = wr_addr[s];
        wdata = in_data[s];
      end
    end
  end

  // The frame classified, c's, and its key (dpu0_pkg).
  dpu0_arb #(
      .N(N)
  ) u_class (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (frame),
      .grant(classified)
  );

  int               c;
  desc_t            cd;
  logic [511:0]     h;
  logic [KEY_W-1:0] key;

  always_comb begin
    c = 0;
    for (int s = 0; s < N; s++) if (classified[s]) c = s;
    cd = frame_desc[c];
    h  = head[c];
  end

  function automatic logic [7:0] b(int i);
    return h[8*i+:8];
  endfunction

  logic ipv4, first, frag, l4;
  logic [7:0] k[32];

  assign ipv4  = cd.len >= LEN_W'(34) && b(12) == 8'h08 && b(13) == 8'h00 && b(14)[7:4] == 4'd4;
  // Fragment offset zero; with More Fragments, a fragment.
  assign first = b(20)[4:0] == '0 && b(21) == '0;
  assign frag  = ipv4 && (b(20)[5] || !first);
  assign l4    = ipv4 && cd.len >= LEN_W'(38) && b(14)[3:0] == 4'd5 && first &&
                 (b(23) == 8'd6 || b(23) == 8'd17);

  always_comb begin
    for (int i = 0; i < 32; i++) k[i] = '0;
    k[0] = 8'(cd.vport);
    k[1] = (ipv4 ? KEY_IPV4 : 8'h00) | (l4 ? KEY_L4 : 8'h00) | (frag ? KEY_FRAG : 8'h00) |
           (frag && first ? KEY_FIRST_FRAG : 8'h00);
    for (int i = 0; i < 14; i++) k[2+i] = b(i);
    if (ipv4) begin
      k[16] = b(23);
      for (int i = 0; i < 8; i++) k[20+i] = b(26 + i);
    end
    if (l4) for (int i = 0; i < 4; i++) k[28+i] = b(34 + i);
    for (int i = 0; i < 32; i++) key[8*i+:8] = k[i];
  end

  logic             hit, looked_up;
  logic [IDX_W-1:0] hit_index;
  action_t          hit_action;

  assign looked_up = classified != '0 && c != CPU;

  dpu0_table #(
      .VPORTS(VPORTS)
  ) u_table (
      .clk,
      .rst        (table_rst),
      .req        (table_req),
      .req_is_wr  (table_req_is_wr),
      .addr       (table_addr),
      .wr_data    (table_wr_data),
      .wr_biten   (table_wr_biten),
      .rd_ack     (table_rd_ack),
      .rd_data    (table_rd_data),
      .wr_ack     (table_wr_ack),
      .key,
      .hit,
      .hit_index,
      .hit_action,
      .count      (looked_up && hit),
      .count_index(hit_index),
      .count_bytes(16'(cd.len))
  );

  // Where the frame goes: a queue, or dropped and its slot freed.
  int   to;
  logic drop, enq, class_free;

  logic [QP_W:0]     count_q[NQUEUES];
  logic [QP_W-1:0]   head_q[NQUEUES], tail_q[NQUEUES];
  desc_t             q_q[NQUEUES][QDEPTH];

  always_comb begin
    if (c == CPU) begin
      to   = int'(cd.vport);
      drop = frame_drop[c];
    end else if (hit) begin
      to   = int'(hit_action.vport);
      drop = hit_action.drop;
    end else begin
      to   = Q_CPU;
      drop = 1'b0;
    end
  end

  assign enq        = classified != '0 && !drop && count_q[to] != (QP_W + 1)'(QDEPTH);
  assign class_free = classified != '0 && !enq;

  // The egresses, the uplink's, the host's and the CPU port's, and the
  // queues each takes from: the uplink's, the host's functions', the CPU
  // port's.
  logic [NQUEUES-1:0] q_valid, pop;
  desc_t              q_desc[NQUEUES];

  for (genvar q = 0; q < NQUEUES; q++) begin : g_q
    assign q_valid[q] = count_q[q] != '0;
    assign q_desc[q]  = q_q[q][head_q[q]];
  end

  desc_t uplink_desc[1], host_desc[HOST_NF], cpu_desc[1];

  assign uplink_desc[0] = q_desc[0];
  assign cpu_desc[0]    = q_desc[Q_CPU];
  for (genvar f = 0; f < HOST_NF; f++) begin : g_host_q
    assign host_desc[f] = q_desc[1+f];
  end

  logic [N-1:0]             rd, rd_granted, free, e_busy;
  logic [N-1:0][BUF_W-1:0]  rd_addr;
  logic [N-1:0][SLOT_W-1:0] free_slot;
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
      .rd_data   (rdata),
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
      .rd_data   (rdata),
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
      .rd_data   (rdata),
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

  assign host_rx_fn = 3'(host_q);
  assign cpu_rx_tag = 32'(cpu_vport);

  dpu0_arb #(
      .N(N)
  ) u_rd (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (rd),
      .grant(rd_granted)
  );

  always_comb begin
    re    = rd_granted != '0;
    raddr = '0;
    for (int e = 0; e < N; e++) if (rd_granted[e]) raddr = rd_addr[e];
  end

  always_ff @(posedge clk) begin
    if (!ecpf_rst_n) begin
      free_q <= '1;
      for (int q = 0; q < NQUEUES; q++) begin
        count_q[q] <= '0;
        head_q[q]  <= '0;
        tail_q[q]  <= '0;
      end
    end else begin
      for (int s = 0; s < N; s++) if (alloc_granted[s]) free_q[alloc_slot] <= 1'b0;
      for (int e = 0; e < N; e++) if (free[e]) free_q[free_slot[e]] <= 1'b1;
      if (class_free) free_q[cd.slot] <= 1'b1;

      for (int q = 0; q < NQUEUES; q++) begin
        logic in, out;
        in  = enq && to == q;
        out = pop[q];
        if (in) begin
          q_q[q][tail_q[q]] <= cd;
          tail_q[q]         <= tail_q[q] + 1'b1;
        end
        if (out) head_q[q] <= head_q[q] + 1'b1;
        count_q[q] <= count_q[q] + (QP_W + 1)'(in) - (QP_W + 1)'(out);
      end
    end
  end

  assign busy = in_busy != '0 || e_busy != '0;

  logic unused;
  assign unused = ^{uplink_q, uplink_vport, host_vport, cpu_q};

endmodule

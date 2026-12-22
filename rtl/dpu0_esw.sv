// The eSwitch. Vport 0 is the uplink, eth_*; vport 1 + f is the host's
// function f, host_*. The CPU port, cpu_*, is the eSwitch manager's, each
// of its frames tagged with a vport on cpu_*_tag, in the tag's low 16 bits.
//
// Each frame from the uplink, the host or the CPU port goes into the packet
// buffer, a slot each, through the source's dpu0_ingress, and then is
// classified, one at a time. One from the uplink or the host is parsed
// (dpu0_parser) and its key looked up in the flow table (dpu0_table),
// which the eSwitch manager's commands write (dpu0_ctrl): a rule forwards
// it to a set of vports, a copy each, or drops it, and a miss, as a
// BlueField's slow path, goes to the CPU port as a packet-in tagged with
// its vport. A ct rule looks the frame's connection up in the connection
// table (dpu0_ct), and then the frame up again, in the rule's chain with
// the connection's state, a cycle each; a frame whose connection is not
// there, a TCP segment conntrack must see (tcp_ctl), or one whose rule
// there is ct again, takes the slow path as a miss does, to be looked up
// from the start in software. A packet-out from the CPU port goes to the vport its tag
// names, or is dropped if there is none. Each vport and the CPU port has a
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

    // The eSwitch manager's commands to the tables (dpu0_ctrl), the
    // counters of the entry they name, and the tables' reset.
    input  logic                   table_rst,
    input  cmd_t                   cmd,
    output logic [63:0]            cmd_packets,
    output logic [63:0]            cmd_bytes,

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
  logic [N-1:0]              classified, holds, in_busy;
  logic [N-1:0][BUF_W-1:0]   wr_addr;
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
        .frame        (frame[s]),
        .frame_desc   (frame_desc[s]),
        .frame_head   (head[s]),
        .frame_drop   (frame_drop[s]),
        .classified   (classified[s]),
        .holds        (holds[s]),
        .busy         (in_busy[s])
    );
  end

  // The free slots, the lowest of them granted to an ingress at a time.
  logic [SLOTS-1:0] free_q;

  always_comb begin
    alloc_slot = '0;
    for (int i = SLOTS - 1; i >= 0; i--) if (free_q[i]) alloc_slot = SLOT_W'(i);
  end

  rr_arb #(
      .N(N)
  ) u_alloc (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (alloc & {N{free_q != '0}}),
      .grant(alloc_granted)
  );

  rr_arb #(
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

  // The classifier, taking a frame, c's, once it has sent the last on, in
  // K_FRAME; and for a ct rule, its connection in K_CT and its lookup again
  // in K_AGAIN. d is the frame and key the key looked up.
  typedef enum logic [1:0] {K_FRAME, K_CT, K_AGAIN} kstate_t;

  kstate_t kstate_q;

  rr_arb #(
      .N(N)
  ) u_class (
      .clk,
      .rst_n(ecpf_rst_n),
      .req  (frame & {N{kstate_q == K_FRAME}}),
      .grant(classified)
  );

  int               c;
  desc_t            cd, cd_q, d;
  logic [511:0]     h;
  logic [KEY_W-1:0] parsed, key, key_q;
  logic             tcp_ctl, tcp_ctl_q;
  logic [15:0]      zone_q;
  logic [7:0]       chain_q;

  always_comb begin
    c = 0;
    for (int s = 0; s < N; s++) if (classified[s]) c = s;
    cd = frame_desc[c];
    h  = head[c];
  end

  dpu0_parser u_parser (
      .head (h),
      .len  (cd.len),
      .vport(cd.vport),
      .key  (parsed),
      .tcp_ctl
  );

  assign d   = kstate_q == K_FRAME ? cd : cd_q;
  assign key = kstate_q == K_AGAIN ? key_q : parsed;

  logic             hit, looked_up, go_ct;
  logic [IDX_W-1:0] hit_index;
  action_t          hit_action;
  logic [63:0]      table_packets, table_bytes;

  assign looked_up = kstate_q == K_FRAME && classified != '0 && c != CPU || kstate_q == K_AGAIN;
  assign go_ct     = kstate_q == K_FRAME && looked_up && hit && hit_action.ct;

  dpu0_table u_table (
      .clk,
      .rst          (table_rst),
      .cmd,
      .entry_packets(table_packets),
      .entry_bytes  (table_bytes),
      .key,
      .hit,
      .hit_index,
      .hit_action,
      .count      (looked_up && hit),
      .count_index(hit_index),
      .count_bytes(16'(d.len))
  );

  // The frame's connection, if it has one the table holds and the
  // eSwitch may take it by.
  logic              ct_hit, ct_reply, conn;
  logic [CONN_W-1:0] ct_index;
  logic [63:0]       ct_packets, ct_bytes;

  assign conn = kstate_q == K_CT && ct_hit && (key_q[8*KEY_FLAGS+:8] & KEY_L4) != '0 && !tcp_ctl_q;

  dpu0_ct u_ct (
      .clk,
      .rst          (table_rst),
      .cmd,
      .entry_packets(ct_packets),
      .entry_bytes  (ct_bytes),
      .key          (key_q),
      .zone         (zone_q),
      .hit          (ct_hit),
      .hit_index    (ct_index),
      .hit_reply    (ct_reply),
      .count        (conn),
      .count_index  (ct_index),
      .count_bytes  (16'(d.len))
  );

  assign cmd_packets = cmd.ct ? ct_packets : table_packets;
  assign cmd_bytes   = cmd.ct ? ct_bytes : table_bytes;

  always_ff @(posedge clk) begin
    if (!ecpf_rst_n) begin
      kstate_q <= K_FRAME;
    end else begin
      case (kstate_q)
        K_FRAME: begin
          if (go_ct) kstate_q <= K_CT;
          cd_q      <= cd;
          key_q     <= parsed;
          tcp_ctl_q <= tcp_ctl;
          zone_q    <= hit_action.zone;
          chain_q   <= hit_action.chain;
        end
        K_CT: begin
          kstate_q <= conn ? K_AGAIN : K_FRAME;
          key_q[8*KEY_CHAIN+:8] <= chain_q;
          key_q[8*KEY_CT+:8]    <= CT_TRK | CT_EST | (ct_reply ? CT_RPL : 8'h00);
        end
        default: kstate_q <= K_FRAME;
      endcase
    end
  end

  // The frame sent on, the queues it goes to, those of them with room, and
  // whether it goes to none, its slot freed.
  logic               routing, class_free;
  logic [NQUEUES-1:0] dest, enq;

  logic [QP_W:0] count[NQUEUES];

  always_comb begin
    routing = 1'b0;
    dest    = '0;
    case (kstate_q)
      K_FRAME: begin
        routing = classified != '0 && !go_ct;
        if (c == CPU) begin
          if (!frame_drop[c]) dest[cd.vport] = 1'b1;
        end else if (hit) begin
          dest[VPORTS-1:0] = hit_action.vports[VPORTS-1:0];
        end else begin
          dest[Q_CPU] = 1'b1;
        end
      end
      K_CT: begin
        routing     = !conn;
        dest[Q_CPU] = 1'b1;
      end
      default: begin
        routing = 1'b1;
        if (hit && !hit_action.ct) dest[VPORTS-1:0] = hit_action.vports[VPORTS-1:0];
        else dest[Q_CPU] = 1'b1;
      end
    endcase
  end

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

  assign host_rx_fn = pcie_pkg::fn_t'(host_q);
  assign cpu_rx_tag = 32'(cpu_vport);

  rr_arb #(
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
    end else begin
      for (int s = 0; s < N; s++) if (alloc_granted[s]) free_q[alloc_slot] <= 1'b0;
      if (routing) refs_q[d.slot] <= $bits(refs_q[0])'($countones(enq));
      if (class_free) free_q[d.slot] <= 1'b1;
      for (int i = 0; i < SLOTS; i++) begin
        logic [$bits(refs_q[0])-1:0] n;
        n = '0;
        for (int e = 0; e < N; e++) if (free[e] && free_slot[e] == SLOT_W'(i)) n += 1'b1;
        if (n != '0) begin
          refs_q[i] <= refs_q[i] - n;
          if (refs_q[i] == n) free_q[i] <= 1'b1;
        end
      end
    end
  end

  assign busy = in_busy != '0 || kstate_q != K_FRAME || e_busy != '0;

`ifndef SYNTHESIS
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
      .free      (free_q),
      .holds,
      .frame_desc,
      .classifies(kstate_q != K_FRAME),
      .class_slot(cd_q.slot),
      .queued,
      .count,
      .reads     (rd),
      .rd_addr,
      .refs      (refs_q)
  );
`else
  logic unused_holds;
  assign unused_holds = ^holds;
`endif

  logic unused;
  assign unused = ^{uplink_q, uplink_vport, host_vport, cpu_q, hit_action.vports};

endmodule

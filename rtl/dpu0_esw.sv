// The eSwitch. Vport 0 is the uplink, eth_*; vport 1 + f is the host's
// function f, host_*. The CPU port, cpu_*, is the eSwitch manager's, its
// frames each behind a tag (dpu0_pkg, TAG_LEN).
//
// A frame from the uplink or the host goes through dpu0_ingress, which
// looks it up in the flow table (dpu0_table): a rule forwards it to a vport
// or drops it, and a miss, as a BlueField's slow path, goes to the CPU port
// as a packet-in, tagged with its vport. A packet-out from the CPU port
// goes out the vport its tag names, or is dropped if there is none.
//
// Each destination, the uplink, the host and the CPU port, takes a frame at
// a time from the sources that have one for it, in turn. A link reset in
// the middle of a frame leaves its start to run into the next frame to the
// same place.
module dpu0_esw
  import dpu0_pkg::*;
#(
    parameter int VPORTS
) (
    input  logic        clk,
    input  logic        rst_n,
    input  logic        ecpf_rst_n,

    input  logic        eth_rx_valid,
    input  logic        eth_rx_last,
    input  logic [2:0]  eth_rx_bytes,
    input  logic [31:0] eth_rx_data,
    output logic        eth_rx_ready,
    output logic        eth_tx_valid,
    output logic        eth_tx_last,
    output logic [2:0]  eth_tx_bytes,
    output logic [31:0] eth_tx_data,

    output logic        host_rx_valid,
    output logic        host_rx_last,
    output logic [2:0]  host_rx_bytes,
    output logic [31:0] host_rx_data,
    output logic [2:0]  host_rx_fn,
    input  logic        host_tx_valid,
    input  logic        host_tx_last,
    input  logic [2:0]  host_tx_bytes,
    input  logic [31:0] host_tx_data,
    input  logic [2:0]  host_tx_fn,
    output logic        host_tx_ready,

    output logic        cpu_rx_valid,
    output logic        cpu_rx_last,
    output logic [2:0]  cpu_rx_bytes,
    output logic [31:0] cpu_rx_data,
    input  logic        cpu_tx_valid,
    input  logic        cpu_tx_last,
    input  logic [2:0]  cpu_tx_bytes,
    input  logic [31:0] cpu_tx_data,
    output logic        cpu_tx_ready,

    // The flow table's registers, the eSwitch manager's, and their reset.
    input  logic        table_rst,
    input  logic        table_req,
    input  logic        table_req_is_wr,
    input  logic [6:0]  table_addr,
    input  logic [31:0] table_wr_data,
    input  logic [31:0] table_wr_biten,
    output logic        table_rd_ack,
    output logic [31:0] table_rd_data,
    output logic        table_wr_ack,

    output logic        busy
);

  // Sources: the uplink's and the host's frames through their ingress, and
  // packet-outs. Destinations: the uplink, the host, the CPU port.
  localparam int S_UPLINK = 0, S_HOST = 1, S_CPU = 2, NS = 3;
  localparam int D_UPLINK = 0, D_HOST = 1, D_CPU = 2, ND = 3;

  logic [NS-1:0]       s_valid, s_last, s_ready;
  logic [NS-1:0][2:0]  s_bytes, s_vport;
  logic [NS-1:0][31:0] s_data;
  logic [NS-1:0][1:0]  s_dest;
  logic [NS-1:0]       s_cpu;

  // The ingresses, the uplink's first, and the lookups they take in turn.
  logic [1:0]                 lookup, granted, ing_busy, count;
  logic [1:0][KEY_W-1:0]      key;
  logic [1:0][IDX_W-1:0]      count_index;
  logic [1:0][15:0]           count_bytes;
  logic                       hit, turn_q;
  logic [IDX_W-1:0]           hit_index;
  action_t                    hit_action;

  assign granted[0] = lookup[0] && (!lookup[1] || !turn_q);
  assign granted[1] = lookup[1] && !granted[0];

  always_ff @(posedge clk) begin
    if (!ecpf_rst_n) turn_q <= 1'b0;
    else if (granted != '0) turn_q <= granted[0];
  end

  dpu0_ingress u_uplink (
      .clk,
      .rst_n      (ecpf_rst_n),
      .in_valid   (eth_rx_valid),
      .in_last    (eth_rx_last),
      .in_bytes   (eth_rx_bytes),
      .in_data    (eth_rx_data),
      .in_vport   (3'd0),
      .in_ready   (eth_rx_ready),
      .lookup     (lookup[0]),
      .key        (key[0]),
      .granted    (granted[0]),
      .hit,
      .hit_index,
      .hit_action,
      .out_valid  (s_valid[S_UPLINK]),
      .out_last   (s_last[S_UPLINK]),
      .out_bytes  (s_bytes[S_UPLINK]),
      .out_data   (s_data[S_UPLINK]),
      .out_cpu    (s_cpu[S_UPLINK]),
      .out_vport  (s_vport[S_UPLINK]),
      .out_ready  (s_ready[S_UPLINK]),
      .count      (count[0]),
      .count_index(count_index[0]),
      .count_bytes(count_bytes[0]),
      .busy       (ing_busy[0])
  );

  dpu0_ingress u_host (
      .clk,
      .rst_n,
      .in_valid   (host_tx_valid),
      .in_last    (host_tx_last),
      .in_bytes   (host_tx_bytes),
      .in_data    (host_tx_data),
      .in_vport   (host_tx_fn + 3'd1),
      .in_ready   (host_tx_ready),
      .lookup     (lookup[1]),
      .key        (key[1]),
      .granted    (granted[1]),
      .hit,
      .hit_index,
      .hit_action,
      .out_valid  (s_valid[S_HOST]),
      .out_last   (s_last[S_HOST]),
      .out_bytes  (s_bytes[S_HOST]),
      .out_data   (s_data[S_HOST]),
      .out_cpu    (s_cpu[S_HOST]),
      .out_vport  (s_vport[S_HOST]),
      .out_ready  (s_ready[S_HOST]),
      .count      (count[1]),
      .count_index(count_index[1]),
      .count_bytes(count_bytes[1]),
      .busy       (ing_busy[1])
  );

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
      .key        (granted[0] ? key[0] : key[1]),
      .hit,
      .hit_index,
      .hit_action,
      .count,
      .count_index,
      .count_bytes
  );

  // A packet-out's tag is taken first, then its frame goes on as a source's.
  logic       out_tagged_q, out_drop_q;
  logic [2:0] out_vport_q;

  assign s_valid[S_CPU] = cpu_tx_valid && out_tagged_q && !out_drop_q;
  assign s_last[S_CPU]  = cpu_tx_last;
  assign s_bytes[S_CPU] = cpu_tx_bytes;
  assign s_data[S_CPU]  = cpu_tx_data;
  assign s_vport[S_CPU] = out_vport_q;
  assign s_cpu[S_CPU]   = 1'b0;
  assign cpu_tx_ready   = !out_tagged_q || out_drop_q || s_ready[S_CPU];

  always_ff @(posedge clk) begin
    if (!ecpf_rst_n) begin
      out_tagged_q <= 1'b0;
    end else if (cpu_tx_valid && cpu_tx_ready) begin
      out_tagged_q <= !cpu_tx_last;
      if (!out_tagged_q) begin
        out_vport_q <= cpu_tx_data[2:0];
        out_drop_q  <= cpu_tx_data[15:0] >= 16'(VPORTS);
      end
    end
  end

  // Where each source's frame goes: on a miss to the CPU port, else to its
  // vport.
  for (genvar s = 0; s < NS; s++) begin : g_dest
    assign s_dest[s] = s_cpu[s] ? 2'(D_CPU) : s_vport[s] == 3'd0 ? 2'(D_UPLINK) : 2'(D_HOST);
  end

  // Each destination's source: owner_q's until its last beat, then the
  // next in turn after last_q that has a frame for it, NS for none.
  localparam logic [1:0] NONE = 2'(NS);

  logic [ND-1:0][1:0] owner_q, last_q, owner;
  logic [NS-1:0]      s_rst;

  assign s_rst[S_UPLINK] = !ecpf_rst_n;
  assign s_rst[S_HOST]   = !rst_n;
  assign s_rst[S_CPU]    = !ecpf_rst_n;

  // The source i after `last`.
  function automatic logic [1:0] after(logic [1:0] last, int i);
    return 2'((int'(last) + i) % NS);
  endfunction

  always_comb begin
    for (int d = 0; d < ND; d++) begin
      owner[d] = owner_q[d];
      if (owner_q[d] == NONE) begin
        for (int i = NS; i >= 1; i--) begin
          if (s_valid[after(last_q[d], i)] && s_dest[after(last_q[d], i)] == 2'(d)) begin
            owner[d] = after(last_q[d], i);
          end
        end
      end
    end
  end

  // A packet-in's tag goes first, as its source waits.
  logic          in_tagged_q;
  logic [ND-1:0] d_ready;

  assign d_ready = {in_tagged_q, 2'b11};

  for (genvar s = 0; s < NS; s++) begin : g_ready
    assign s_ready[s] = owner[s_dest[s]] == 2'(s) && d_ready[s_dest[s]];
  end

  logic [ND-1:0]       d_valid, d_last;
  logic [ND-1:0][2:0]  d_bytes, d_vport;
  logic [ND-1:0][31:0] d_data;

  for (genvar d = 0; d < ND; d++) begin : g_out
    logic [1:0] o;
    assign o          = owner[d] == NONE ? 2'd0 : owner[d];
    assign d_valid[d] = owner[d] != NONE && s_valid[o];
    assign d_last[d]  = s_last[o];
    assign d_bytes[d] = s_bytes[o];
    assign d_data[d]  = s_data[o];
    assign d_vport[d] = s_vport[o];
  end

  always_ff @(posedge clk) begin
    for (int d = 0; d < ND; d++) begin
      if (!ecpf_rst_n || (owner_q[d] != NONE && s_rst[owner_q[d]])) begin
        owner_q[d] <= NONE;
        last_q[d]  <= 2'(NS - 1);
        if (d == D_CPU) in_tagged_q <= 1'b0;
      end else if (d_valid[d]) begin
        owner_q[d] <= d_ready[d] && d_last[d] ? NONE : owner[d];
        if (d_ready[d] && d_last[d]) last_q[d] <= owner[d];
        if (d == D_CPU) in_tagged_q <= !(in_tagged_q && d_last[d]);
      end
    end
  end

  assign eth_tx_valid  = d_valid[D_UPLINK];
  assign eth_tx_last   = d_last[D_UPLINK];
  assign eth_tx_bytes  = d_bytes[D_UPLINK];
  assign eth_tx_data   = d_data[D_UPLINK];
  assign host_rx_valid = d_valid[D_HOST];
  assign host_rx_last  = d_last[D_HOST];
  assign host_rx_bytes = d_bytes[D_HOST];
  assign host_rx_data  = d_data[D_HOST];
  assign host_rx_fn    = d_vport[D_HOST] - 3'd1;
  assign cpu_rx_valid  = d_valid[D_CPU];
  assign cpu_rx_last   = in_tagged_q && d_last[D_CPU];
  assign cpu_rx_bytes  = in_tagged_q ? d_bytes[D_CPU] : 3'(TAG_LEN);
  assign cpu_rx_data   = in_tagged_q ? d_data[D_CPU] : 32'(d_vport[D_CPU]);

  assign busy = ing_busy != '0 || owner_q != {ND{NONE}};

  logic unused;
  assign unused = ^d_vport[D_UPLINK];

endmodule

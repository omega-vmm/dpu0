`include "pcie_core.svh"
`include "virtio_pci.svh"

// A link's NF functions, the PF and its VFs, on the virtio PCI transport
// (virtio_pci): each its own register block, the host's (dpu0_regs) or the
// eSwitch manager's (dpu0_ecpf_regs), and a virtio-net queue pair, whose
// frames are on eth_* with its function on eth_*_pair and its room on
// eth_rx_room, dropping one cut off by eth_rx_abort; the eSwitch manager's
// carry the CPU port's tag, eth_*_tag, and it has a controlq after them, the
// flow table's commands (dpu0_ctrl).
module dpu0_fns
  import dpu0_pkg::*;
#(
    parameter bit          ECPF,
    parameter int          NF,
    parameter int          VPORTS,
    parameter int          BAR0_W,
    parameter int          CAPS_DW,
    parameter int          CAPS_DWS,
    parameter int          WINDOW_DW,
    parameter logic [31:0] CAPS[CAPS_DWS],
    parameter int          VECTORS,
    parameter int          DATA_W
) (
    input  logic        clk,
    input  logic        rst_n,
    input  pcie_pkg::fns_t fn_active,
    input  pcie_pkg::fns_t bus_master,
    `PCIE_BAR0,
    `PCIE_DMA,
    `PCIE_MSIX,
    `PCIE_CFG_EXT,

    input  logic         eth_rx_abort,
    input  logic         eth_rx_valid,
    input  logic         eth_rx_last,
    input  logic [6:0]   eth_rx_bytes,
    input  logic [511:0] eth_rx_data,
    input  logic [2:0]   eth_rx_pair,
    input  logic [31:0]  eth_rx_tag,
    output logic [NF-1:0] eth_rx_room,
    output logic         eth_tx_valid,
    output logic         eth_tx_last,
    output logic [6:0]   eth_tx_bytes,
    output logic [511:0] eth_tx_data,
    output logic [2:0]   eth_tx_pair,
    output logic [31:0]  eth_tx_tag,
    input  logic         eth_tx_ready,

    // The eSwitch manager's commands to the eSwitch's tables, their
    // results, and the tables' reset with its function.
    output logic             table_rst,
    output cmd_t             cmd,
    input  cmd_result_t      cmd_result,
    input  logic             flows_on,
    input  logic             flows_active,
    input  logic [31:0]      flows_lost,

    output logic        busy
);

  localparam int REGS_W = ECPF ? dpu0_ecpf_regs_pkg::DPU0_ECPF_REGS_MIN_ADDR_WIDTH
                               : dpu0_regs_pkg::DPU0_REGS_MIN_ADDR_WIDTH;

  `VIRTIO_PCI_WIRES;

  for (genvar f = 0; f < NF; f++) begin : g_fn
    if (ECPF) begin : g_mgr
      `VIRTIO_PCI_REGS(dpu0_ecpf_regs, f);
      assign hwif_in.VPORTS.VPORTS.next   = 16'(VPORTS);
      assign hwif_in.ENTRIES.ENTRIES.next = 16'(ENTRIES);
      assign hwif_in.CONNS.CONNS.next     = 16'(CONNS);
      assign hwif_in.PARSER.ROWS.next     = 16'(PARSE_ROWS);
      assign hwif_in.PARSER.STEPS.next    = 16'(PARSE_STEPS);
      assign hwif_in.KEY.BYTES.next       = 16'(KEY_LEN);
      assign hwif_in.EXACT.BYTES.next     = 16'(EXACT_LEN);
      assign hwif_in.EXACT.KEYSETS.next   = 16'(KEYSETS);
      assign hwif_in.EDITS.EDITS.next     = 16'(EDITS);
      assign hwif_in.FLOWS.WAYS.next      = 8'(FLOW_WAYS);
      assign hwif_in.FLOWS.LOG2.next      = 8'(FLOW_SET_W);
      assign hwif_in.FLOWS.ACTIVE.next    = flows_active;
      assign hwif_in.LOST.FRAMES.next     = flows_lost;
    end else begin : g_host
      `VIRTIO_PCI_REGS(dpu0_regs, f);
    end
  end

  if (ECPF && NF != 1) begin : g_check
    $error("the eSwitch manager is one function: NF is %0d", NF);
  end
  assign table_rst = !rst_n || !fn_active[0] || dev_reset[0];

  // The queues: each function's pair and the eSwitch manager's controlq.
  localparam int NQ    = ECPF ? 3 : 2;
  localparam int CTRLQ = 2;

  logic                chain_valid, r_op_valid, r_op_ready, w_op_valid, w_op_ready;
  logic                rs_valid, rs_end, rs_err, ws_valid, ws_ready, ws_end, ws_err, fn_busy;
  logic [NF-1:0]       up;
  logic [NF*NQ-1:0]    want;
  logic [15:0]         rs_queue, ws_queue;
  virtio_pkg::chain_t  chain;
  virtio_pkg::op_t     r_op, w_op;
  logic [DATA_W-1:0]   rs_data, ws_data;

  virtio_pci #(
      .NF       (NF),
      .BAR0_W   (BAR0_W),
      .REGS_W   (REGS_W),
      .CAPS_DW  (CAPS_DW),
      .CAPS_DWS (CAPS_DWS),
      .WINDOW_DW(WINDOW_DW),
      .CAPS     (CAPS),
      .VECTORS  (VECTORS),
      .NQ       (NQ),
      .QSIZE    (QSIZE),
      .CHAINS   (CHAINS),
      .READS    (READS),
      .FEATURES (FEATURES),
      .DATA_W   (DATA_W)
  ) u_virtio (
      .*,
      .fn_active (fn_active[NF-1:0]),
      .bus_master(bus_master[NF-1:0])
  );

  logic                net_chain, net_rs_valid, net_rs_end, net_r_op_valid, net_r_op_ready;
  logic                net_w_op_valid, net_w_op_ready, net_ws_valid, net_ws_ready, net_busy;
  logic                eth_rx_ready;
  logic [2*NF-1:0]     net_want;
  virtio_pkg::op_t     net_r_op, net_w_op;
  logic [DATA_W-1:0]   net_ws_data;

  virtio_net #(
      .NP       (NF),
      .TAG      (ECPF),
      .DATA_W   (DATA_W),
      .TX_BEATS (TX_BEATS),
      .RX_FRAMES(RX_FRAMES)
  ) u_net (
      .*,
      .want       (net_want),
      .chain_valid(net_chain),
      .r_op_valid (net_r_op_valid),
      .r_op_ready (net_r_op_ready),
      .r_op       (net_r_op),
      .rs_valid   (net_rs_valid),
      .rs_end     (net_rs_end),
      .w_op_valid (net_w_op_valid),
      .w_op_ready (net_w_op_ready),
      .w_op       (net_w_op),
      .ws_valid   (net_ws_valid),
      .ws_ready   (net_ws_ready),
      .ws_data    (net_ws_data),
      .busy       (net_busy)
  );

  if (ECPF) begin : g_ctrl
    // The controlq's chains are dpu0_ctrl's, one at a time, on an engine it
    // shares with virtio_net.
    logic              one_chain, op_valid, op_ready, op_write, op_done, op_err, fin, ctrl_busy;
    logic              one_rs_valid, one_ws_valid, one_ws_ready, ctrl_want, ctrl_chain;
    logic              c_r_op_valid, c_r_op_ready, c_w_op_valid, c_w_op_ready, c_ws_valid;
    logic              c_ws_ready;
    logic [NQ-1:0]     ctrl_wants;
    logic [31:0]       chain_rlen, chain_wlen, op_off, op_len;
    logic [DATA_W-1:0] one_ws_data, c_ws_data;
    virtio_pkg::op_t   c_r_op, c_w_op;

    assign ctrl_chain   = chain.at.qid == 16'(CTRLQ);
    assign net_chain    = chain_valid && !ctrl_chain;
    assign net_rs_valid = rs_valid && rs_queue != 16'(CTRLQ);
    assign net_rs_end   = rs_end && rs_queue != 16'(CTRLQ);
    assign want         = ctrl_wants | NQ'(net_want);
    assign fn_busy      = net_busy || ctrl_busy || one_chain;

    virtio_serial #(
        .NF    (NF),
        .NQ    (NQ),
        .DATA_W(DATA_W)
    ) u_serial (
        .*,
        .vq_want       (ctrl_wants),
        .vq_chain_valid(chain_valid && ctrl_chain),
        .vq_chain      (chain),
        .r_op_valid    (c_r_op_valid),
        .r_op_ready    (c_r_op_ready),
        .r_op          (c_r_op),
        .vq_rs_valid   (rs_valid),
        .w_op_valid    (c_w_op_valid),
        .w_op_ready    (c_w_op_ready),
        .w_op          (c_w_op),
        .vq_ws_valid   (c_ws_valid),
        .vq_ws_ready   (c_ws_ready),
        .vq_ws_data    (c_ws_data),
        .want          ({ctrl_want, 2'b00}),
        .chain         (one_chain),
        /* verilator lint_off PINCONNECTEMPTY */
        .chain_queue   (),
        /* verilator lint_on PINCONNECTEMPTY */
        .rs_valid      (one_rs_valid),
        .ws_valid      (one_ws_valid),
        .ws_ready      (one_ws_ready),
        .ws_data       (one_ws_data)
    );

    dpu0_ctrl #(
        .VPORTS(VPORTS),
        .DATA_W(DATA_W)
    ) u_ctrl (
        .*,
        .want    (ctrl_want),
        .chain   (one_chain),
        .rs_valid(one_rs_valid),
        .ws_valid(one_ws_valid),
        .ws_ready(one_ws_ready),
        .ws_data (one_ws_data),
        .busy    (ctrl_busy)
    );

    virtio_share #(
        .DATA_W(DATA_W)
    ) u_share (
        .*,
        .a_r_op_valid(c_r_op_valid),
        .a_r_op_ready(c_r_op_ready),
        .a_r_op      (c_r_op),
        .a_w_op_valid(c_w_op_valid),
        .a_w_op_ready(c_w_op_ready),
        .a_w_op      (c_w_op),
        .a_ws_valid  (c_ws_valid),
        .a_ws_ready  (c_ws_ready),
        .a_ws_data   (c_ws_data),
        .b_r_op_valid(net_r_op_valid),
        .b_r_op_ready(net_r_op_ready),
        .b_r_op      (net_r_op),
        .b_w_op_valid(net_w_op_valid),
        .b_w_op_ready(net_w_op_ready),
        .b_w_op      (net_w_op),
        .b_ws_valid  (net_ws_valid),
        .b_ws_ready  (net_ws_ready),
        .b_ws_data   (net_ws_data)
    );
  end else begin : g_no_ctrl
    assign net_chain      = chain_valid;
    assign net_rs_valid   = rs_valid;
    assign net_rs_end     = rs_end;
    assign want           = (NF*NQ)'(net_want);
    assign fn_busy        = net_busy;
    assign r_op_valid     = net_r_op_valid;
    assign net_r_op_ready = r_op_ready;
    assign r_op           = net_r_op;
    assign w_op_valid     = net_w_op_valid;
    assign net_w_op_ready = w_op_ready;
    assign w_op           = net_w_op;
    assign ws_valid       = net_ws_valid;
    assign net_ws_ready   = ws_ready;
    assign ws_data        = net_ws_data;
    assign cmd            = '0;
  end

  logic unused;
  assign unused = ^{fn_active, bus_master, eth_rx_ready, cmd_result, flows_on, flows_active, flows_lost, up, rs_queue, ws_queue, ws_end, ws_err};

endmodule

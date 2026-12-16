`include "pcie_core.svh"
`include "virtio_pci.svh"

// A link's NF functions, the PF and its VFs, on the virtio PCI transport
// (virtio_pci): each its own register block, the host's (dpu0_regs) or the
// eSwitch manager's (dpu0_ecpf_regs), and a virtio-net queue pair, whose
// frames are on eth_* with its function on eth_*_pair and its room on
// eth_rx_room; the eSwitch manager's carry the CPU port's tag, eth_*_tag,
// and it has a controlq after them, the flow table's commands (dpu0_ctrl).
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
    input  logic [7:0]  fn_active,
    `PCIE_BAR0,
    `PCIE_DMA,
    `PCIE_MSIX,
    `PCIE_CFG_EXT,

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

    // The eSwitch manager's flow table commands, and their reset with its
    // function.
    output logic             table_rst,
    output logic             table_set,
    output logic             table_del,
    output logic [IDX_W-1:0] table_entry,
    output logic [KEY_W-1:0] table_key,
    output logic [KEY_W-1:0] table_mask,
    output action_t          table_action,
    input  logic [63:0]      table_packets,
    input  logic [63:0]      table_bytes,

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

  logic                chain, op_ready, op_valid, op_write, fin, op_done, op_err;
  logic                rs_valid, ws_valid, ws_ready, fn_busy;
  logic [NF*NQ-1:0]    want;
  logic [15:0]         chain_queue;
  logic [31:0]         chain_rlen, chain_wlen, op_off, op_len;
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
      .FEATURES (FEATURES),
      .DATA_W   (DATA_W)
  ) u_virtio (
      .*,
      .fn_active(fn_active[NF-1:0])
  );

  // A chain is the controlq's or virtio_net's, which each take the
  // virtqueue's operations in turn.
  logic                ctrl, net_chain, net_op_valid, net_op_write, net_fin, net_ws_valid;
  logic                ctrl_want, ctrl_op_valid, ctrl_op_write, ctrl_fin, ctrl_ws_valid;
  logic                net_busy, ctrl_busy, eth_rx_ready;
  logic [2*NF-1:0]     net_want;
  logic [31:0]         net_op_off, net_op_len, ctrl_op_off, ctrl_op_len;
  logic [DATA_W-1:0]   net_ws_data, ctrl_ws_data;

  assign ctrl      = ECPF && chain_queue == 16'(CTRLQ);
  assign net_chain = chain && !ctrl;
  assign want      = ECPF ? (NF*NQ)'({ctrl_want, net_want}) : (NF*NQ)'(net_want);
  assign op_valid  = ctrl ? ctrl_op_valid : net_op_valid;
  assign op_write  = ctrl ? ctrl_op_write : net_op_write;
  assign op_off    = ctrl ? ctrl_op_off : net_op_off;
  assign op_len    = ctrl ? ctrl_op_len : net_op_len;
  assign fin       = ctrl ? ctrl_fin : net_fin;
  assign ws_valid  = ctrl ? ctrl_ws_valid : net_ws_valid;
  assign ws_data   = ctrl ? ctrl_ws_data : net_ws_data;
  assign fn_busy   = net_busy || ctrl_busy;

  virtio_net #(
      .NP    (NF),
      .TAG   (ECPF),
      .DATA_W(DATA_W)
  ) u_net (
      .*,
      .want    (net_want),
      .chain   (net_chain),
      .op_valid(net_op_valid),
      .op_write(net_op_write),
      .op_off  (net_op_off),
      .op_len  (net_op_len),
      .fin     (net_fin),
      .ws_valid(net_ws_valid),
      .ws_data (net_ws_data),
      .busy    (net_busy)
  );

  if (ECPF) begin : g_ctrl
    dpu0_ctrl #(
        .VPORTS(VPORTS),
        .DATA_W(DATA_W)
    ) u_ctrl (
        .*,
        .want    (ctrl_want),
        .chain   (chain && ctrl),
        .op_valid(ctrl_op_valid),
        .op_write(ctrl_op_write),
        .op_off  (ctrl_op_off),
        .op_len  (ctrl_op_len),
        .fin     (ctrl_fin),
        .ws_valid(ctrl_ws_valid),
        .ws_data (ctrl_ws_data),
        .busy    (ctrl_busy)
    );
  end else begin : g_no_ctrl
    assign ctrl_want     = 1'b0;
    assign ctrl_op_valid = 1'b0;
    assign ctrl_op_write = 1'b0;
    assign ctrl_op_off   = '0;
    assign ctrl_op_len   = '0;
    assign ctrl_fin      = 1'b0;
    assign ctrl_ws_valid = 1'b0;
    assign ctrl_ws_data  = '0;
    assign ctrl_busy     = 1'b0;
    assign table_set     = 1'b0;
    assign table_del     = 1'b0;
    assign table_entry   = '0;
    assign table_key     = '0;
    assign table_mask    = '0;
    assign table_action  = '0;
  end

  logic unused;
  assign unused = ^{fn_active, eth_rx_ready, table_packets, table_bytes};

endmodule

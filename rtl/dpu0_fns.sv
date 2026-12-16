`include "pcie_core.svh"
`include "virtio_pci.svh"

// A link's NF functions, the PF and its VFs, on the virtio PCI transport
// (virtio_pci): each its own register block, the host's (dpu0_regs) or the
// eSwitch manager's (dpu0_ecpf_regs), and a virtio-net queue pair, whose
// frames are on eth_* with its function on eth_*_pair and its room on
// eth_rx_room; the eSwitch manager's carry the CPU port's tag, eth_*_tag.
module dpu0_fns #(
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

    // The eSwitch manager's flow table registers (ecpf.rdl, TABLE), its
    // function's, and their reset with it.
    output logic        table_rst,
    output logic        table_req,
    output logic        table_req_is_wr,
    output logic [6:0]  table_addr,
    output logic [31:0] table_wr_data,
    output logic [31:0] table_wr_biten,
    input  logic        table_rd_ack,
    input  logic [31:0] table_rd_data,
    input  logic        table_wr_ack,

    output logic        busy
);

  import dpu0_pkg::*;

  localparam int REGS_W = ECPF ? dpu0_ecpf_regs_pkg::DPU0_ECPF_REGS_MIN_ADDR_WIDTH
                               : dpu0_regs_pkg::DPU0_REGS_MIN_ADDR_WIDTH;

  `VIRTIO_PCI_WIRES;

  for (genvar f = 0; f < NF; f++) begin : g_fn
    if (ECPF) begin : g_mgr
      `VIRTIO_PCI_REGS(dpu0_ecpf_regs, f);
      assign hwif_in.VPORTS.VPORTS.next = 16'(VPORTS);
      assign table_req              = hwif_out.TABLE.req;
      assign table_req_is_wr        = hwif_out.TABLE.req_is_wr;
      assign table_addr             = hwif_out.TABLE.addr;
      assign table_wr_data          = hwif_out.TABLE.wr_data;
      assign table_wr_biten         = hwif_out.TABLE.wr_biten;
      assign hwif_in.TABLE.rd_ack   = table_rd_ack;
      assign hwif_in.TABLE.rd_data  = table_rd_data;
      assign hwif_in.TABLE.wr_ack   = table_wr_ack;
    end else begin : g_host
      `VIRTIO_PCI_REGS(dpu0_regs, f);
    end
  end

  if (ECPF && NF != 1) begin : g_check
    $error("the eSwitch manager is one function: NF is %0d", NF);
  end
  if (!ECPF) begin : g_no_table
    assign table_req       = 1'b0;
    assign table_req_is_wr = 1'b0;
    assign table_addr      = '0;
    assign table_wr_data   = '0;
    assign table_wr_biten  = '0;
  end
  assign table_rst = !rst_n || !fn_active[0] || dev_reset[0];

  localparam int NQ = 2;

  logic                chain, op_ready, op_valid, op_write, fin, op_done, op_err;
  logic                rs_valid, ws_valid, ws_ready, net_busy;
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
      .fn_active(fn_active[NF-1:0]),
      .fn_busy  (net_busy)
  );

  logic eth_rx_ready;

  virtio_net #(
      .NP    (NF),
      .TAG   (ECPF),
      .DATA_W(DATA_W)
  ) u_net (
      .*,
      .busy(net_busy)
  );

  logic unused;
  assign unused = ^{fn_active, eth_rx_ready, table_rd_ack, table_rd_data, table_wr_ack};

endmodule

`include "pcie_core.svh"

// A link's NF functions, the PF and its VFs, on the virtio PCI transport
// (virtio_pci): each its own register block, the host's (dpu0_regs) or the
// eSwitch manager's (dpu0_ecpf_regs), and NQ / 2 virtio-net queue pairs,
// their frames on eth_* with each one's pair, 0 first.
module dpu0_fns #(
    parameter bit          ECPF,
    parameter int          NF,
    parameter int          NQ,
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

    input  logic        eth_rx_valid,
    input  logic        eth_rx_last,
    input  logic [2:0]  eth_rx_bytes,
    input  logic [31:0] eth_rx_data,
    input  logic [2:0]  eth_rx_pair,
    output logic        eth_tx_valid,
    output logic        eth_tx_last,
    output logic [2:0]  eth_tx_bytes,
    output logic [31:0] eth_tx_data,
    output logic [2:0]  eth_tx_pair,
    input  logic        eth_tx_ready,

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

  logic [NF-1:0]       m_axil_awvalid, m_axil_awready, m_axil_wvalid, m_axil_wready;
  logic [NF-1:0]       m_axil_bvalid, m_axil_bready, m_axil_arvalid, m_axil_arready;
  logic [NF-1:0]       m_axil_rvalid, m_axil_rready;
  logic [REGS_W-1:0]   m_axil_awaddr, m_axil_araddr;
  logic [31:0]         m_axil_wdata;
  logic [3:0]          m_axil_wstrb;
  logic [NF-1:0][31:0] m_axil_rdata;
  logic [NF-1:0][1:0]  m_axil_bresp, m_axil_rresp;

  logic [NF-1:0]       common_req, common_req_is_wr, common_rd_ack, common_wr_ack;
  logic [NF-1:0][3:0]  common_dw;
  logic [NF-1:0][31:0] common_wr_data, common_wr_biten, common_rd_data;
  logic [NF-1:0]       notify, isr_queue, isr_config, dev_reset;
  logic [NF-1:0][15:0] notify_queue;

// Function f's register block, of addrmap `regs`.
`define DPU0_REGS(regs) \
    regs``_pkg::regs``__in_t  hwif_in; \
    regs``_pkg::regs``__out_t hwif_out; \
    regs u_regs ( \
        .clk, \
        .rst           (!rst_n || !fn_active[f]), \
        .s_axil_awvalid(m_axil_awvalid[f]), .s_axil_awready(m_axil_awready[f]), \
        .s_axil_awaddr (m_axil_awaddr),     .s_axil_awprot (3'b000), \
        .s_axil_wvalid (m_axil_wvalid[f]),  .s_axil_wready (m_axil_wready[f]), \
        .s_axil_wdata  (m_axil_wdata),      .s_axil_wstrb  (m_axil_wstrb), \
        .s_axil_bvalid (m_axil_bvalid[f]),  .s_axil_bready (m_axil_bready[f]), \
        .s_axil_bresp  (m_axil_bresp[f]),   .s_axil_arvalid(m_axil_arvalid[f]), \
        .s_axil_arready(m_axil_arready[f]), .s_axil_araddr (m_axil_araddr), \
        .s_axil_arprot (3'b000),            .s_axil_rvalid (m_axil_rvalid[f]), \
        .s_axil_rready (m_axil_rready[f]),  .s_axil_rdata  (m_axil_rdata[f]), \
        .s_axil_rresp  (m_axil_rresp[f]), \
        .hwif_in, \
        .hwif_out \
    ); \
    assign common_req[f]            = hwif_out.COMMON.req; \
    assign common_dw[f]             = hwif_out.COMMON.addr[5:2]; \
    assign common_req_is_wr[f]      = hwif_out.COMMON.req_is_wr; \
    assign common_wr_data[f]        = hwif_out.COMMON.wr_data; \
    assign common_wr_biten[f]       = hwif_out.COMMON.wr_biten; \
    assign hwif_in.COMMON.rd_ack    = common_rd_ack[f]; \
    assign hwif_in.COMMON.rd_data   = common_rd_data[f]; \
    assign hwif_in.COMMON.wr_ack    = common_wr_ack[f]; \
    assign notify[f]                = hwif_out.NOTIFY.QUEUE.swmod; \
    assign notify_queue[f]          = hwif_out.NOTIFY.QUEUE.value; \
    assign hwif_in.ISR.QUEUE.hwset  = isr_queue[f]; \
    assign hwif_in.ISR.CONFIG.hwset = isr_config[f]; \
    assign hwif_in.ISR.QUEUE.hwclr  = dev_reset[f]; \
    assign hwif_in.ISR.CONFIG.hwclr = dev_reset[f]

  for (genvar f = 0; f < NF; f++) begin : g_fn
    if (ECPF) begin : g_mgr
      `DPU0_REGS(dpu0_ecpf_regs);
      assign table_req              = hwif_out.TABLE.req;
      assign table_req_is_wr        = hwif_out.TABLE.req_is_wr;
      assign table_addr             = hwif_out.TABLE.addr;
      assign table_wr_data          = hwif_out.TABLE.wr_data;
      assign table_wr_biten         = hwif_out.TABLE.wr_biten;
      assign hwif_in.TABLE.rd_ack   = table_rd_ack;
      assign hwif_in.TABLE.rd_data  = table_rd_data;
      assign hwif_in.TABLE.wr_ack   = table_wr_ack;
    end else begin : g_host
      `DPU0_REGS(dpu0_regs);
    end
  end

`undef DPU0_REGS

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

  // A function's reset is each of its pairs'.
  localparam int NP = NF * NQ / 2;

  logic [NP-1:0] pair_reset;
  logic          eth_rx_ready;

  for (genvar p = 0; p < NP; p++) begin : g_pair
    assign pair_reset[p] = dev_reset[p/(NQ/2)];
  end

  virtio_net #(
      .NP    (NP),
      .DATA_W(DATA_W)
  ) u_net (
      .*,
      .dev_reset(pair_reset),
      .busy     (net_busy)
  );

  logic unused;
  assign unused = ^{fn_active, eth_rx_ready, table_rd_ack, table_rd_data, table_wr_ack};

endmodule

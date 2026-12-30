`include "pcie_core.svh"

// dpu0: a DPU. The host's link has virtio-net functions, the PF and its
// VFs; the DPU's own link, ecpf, has the eSwitch manager, one function with
// a queue pair for the eSwitch's CPU port (dpu0_esw), through which the
// DPU's OS represents each vport. What each link keeps resets with it.
module dpu0 #(
    parameter int BAR0_W      = dpu0_pcie_pkg::BAR0_W,
    parameter int ECPF_BAR0_W = dpu0_pcie_pkg::ECPF_BAR0_W,
    parameter int DATA_W      = 512
) (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       ecpf_rst_n,
    input  pcie_pkg::fns_t fn_active,
    input  pcie_pkg::fns_t ecpf_fn_active,
    input  pcie_pkg::fns_t bus_master,
    input  pcie_pkg::fns_t ecpf_bus_master,
    output logic       busy,
    `PCIE_BAR0,
    `PCIE_DMA,
    `PCIE_MSIX,
    `PCIE_CFG_EXT,
    `PCIE_BAR0_OF(ecpf_, ECPF_BAR0_W),
    `PCIE_DMA_OF(ecpf_),
    `PCIE_MSIX_OF(ecpf_),
    `PCIE_CFG_EXT_OF(ecpf_),
    `PCIE_ETH
);

  import dpu0_pcie_pkg::*;
  import dpu0_pkg::*;

  // The uplink is vport 0, the host's function f vport 1 + f.
  localparam int HOST_NF = 1 + TOTAL_VFS;
  localparam int VPORTS  = 1 + HOST_NF;

`define DPU0_DMA(p) \
    .m_axi_awvalid(p``m_axi_awvalid), .m_axi_awready(p``m_axi_awready), \
    .m_axi_awid(p``m_axi_awid), .m_axi_awaddr(p``m_axi_awaddr), .m_axi_awlen(p``m_axi_awlen), \
    .m_axi_awsize(p``m_axi_awsize), .m_axi_awburst(p``m_axi_awburst), \
    .m_axi_awuser(p``m_axi_awuser), .m_axi_wvalid(p``m_axi_wvalid), \
    .m_axi_wready(p``m_axi_wready), .m_axi_wdata(p``m_axi_wdata), \
    .m_axi_wstrb(p``m_axi_wstrb), .m_axi_wlast(p``m_axi_wlast), \
    .m_axi_bvalid(p``m_axi_bvalid), .m_axi_bready(p``m_axi_bready), .m_axi_bid(p``m_axi_bid), \
    .m_axi_bresp(p``m_axi_bresp), .m_axi_arvalid(p``m_axi_arvalid), \
    .m_axi_arready(p``m_axi_arready), .m_axi_arid(p``m_axi_arid), \
    .m_axi_araddr(p``m_axi_araddr), .m_axi_arlen(p``m_axi_arlen), \
    .m_axi_arsize(p``m_axi_arsize), .m_axi_arburst(p``m_axi_arburst), \
    .m_axi_aruser(p``m_axi_aruser), .m_axi_rvalid(p``m_axi_rvalid), \
    .m_axi_rready(p``m_axi_rready), .m_axi_rid(p``m_axi_rid), .m_axi_rdata(p``m_axi_rdata), \
    .m_axi_rresp(p``m_axi_rresp), .m_axi_rlast(p``m_axi_rlast)

`define DPU0_LINK(p) \
    .rst_n(p``rst_n), .fn_active(p``fn_active), .bus_master(p``bus_master), \
    .s_axil_awvalid(p``s_axil_awvalid), \
    .s_axil_awready(p``s_axil_awready), .s_axil_awaddr(p``s_axil_awaddr), \
    .s_axil_wvalid(p``s_axil_wvalid), .s_axil_wready(p``s_axil_wready), \
    .s_axil_wdata(p``s_axil_wdata), .s_axil_wstrb(p``s_axil_wstrb), \
    .s_axil_bvalid(p``s_axil_bvalid), .s_axil_bready(p``s_axil_bready), \
    .s_axil_bresp(p``s_axil_bresp), .s_axil_arvalid(p``s_axil_arvalid), \
    .s_axil_arready(p``s_axil_arready), .s_axil_araddr(p``s_axil_araddr), \
    .s_axil_rvalid(p``s_axil_rvalid), .s_axil_rready(p``s_axil_rready), \
    .s_axil_rdata(p``s_axil_rdata), .s_axil_rresp(p``s_axil_rresp), \
.irq_valid(p``irq_valid), \
    .irq_fn(p``irq_fn), .irq_vector(p``irq_vector), \
    .cfg_ext_read_received(p``cfg_ext_read_received), \
    .cfg_ext_write_received(p``cfg_ext_write_received), \
    .cfg_ext_register_number(p``cfg_ext_register_number), \
    .cfg_ext_function_number(p``cfg_ext_function_number), \
    .cfg_ext_write_data(p``cfg_ext_write_data), \
    .cfg_ext_write_byte_enable(p``cfg_ext_write_byte_enable), \
    .cfg_ext_read_data(p``cfg_ext_read_data), \
    .cfg_ext_read_data_valid(p``cfg_ext_read_data_valid)

  // The frames of the host's functions, host_*, and of the CPU port, cpu_*.
  logic               host_rx_valid, host_rx_last, host_tx_valid, host_tx_last, host_tx_ready;
  logic               cpu_rx_valid, cpu_rx_last, cpu_tx_valid, cpu_tx_last, cpu_tx_ready;
  logic               cpu_rx_room;
  logic [HOST_NF-1:0] host_rx_room;
  pcie_pkg::fn_t      host_rx_fn, host_tx_fn;
  logic [6:0]         host_rx_bytes, host_tx_bytes, cpu_rx_bytes, cpu_tx_bytes;
  logic [511:0]       host_rx_data, host_tx_data, cpu_rx_data, cpu_tx_data;
  logic [31:0]        cpu_rx_tag, cpu_tx_tag;
  logic               host_busy, cpu_busy;

  // The eSwitch manager's commands to the eSwitch's tables.
  logic        table_rst;
  cmd_t        cmd;
  cmd_result_t cmd_result;

  logic                flows_on, flows_active;
  logic [31:0]         flows_lost;
  logic                mgr_m_axi_awvalid, mgr_m_axi_awready, mgr_m_axi_wvalid, mgr_m_axi_wready;
  logic                mgr_m_axi_wlast, mgr_m_axi_bvalid, mgr_m_axi_bready, mgr_m_axi_arvalid;
  logic                mgr_m_axi_arready, mgr_m_axi_rvalid, mgr_m_axi_rready, mgr_m_axi_rlast;
  logic [15:0]         mgr_m_axi_awid, mgr_m_axi_bid, mgr_m_axi_arid, mgr_m_axi_rid;
  logic [63:0]         mgr_m_axi_awaddr, mgr_m_axi_araddr;
  logic [7:0]          mgr_m_axi_awlen, mgr_m_axi_arlen;
  logic [2:0]          mgr_m_axi_awsize, mgr_m_axi_arsize;
  logic [1:0]          mgr_m_axi_awburst, mgr_m_axi_arburst, mgr_m_axi_bresp, mgr_m_axi_rresp;
  pcie_pkg::fn_t       mgr_m_axi_awuser, mgr_m_axi_aruser;
  logic [DATA_W-1:0]   mgr_m_axi_wdata, mgr_m_axi_rdata;
  logic [DATA_W/8-1:0] mgr_m_axi_wstrb;

  dpu0_fns #(
      .ECPF     (1'b0),
      .NF       (HOST_NF),
      .VPORTS   (VPORTS),
      .BAR0_W   (BAR0_W),
      .CAPS_DW  (CAPS_DW),
      .CAPS_DWS (CAPS_DWS),
      .WINDOW_DW(WINDOW_DW),
      .CAPS     (CAPS),
      .VECTORS  (MSIX_VECTORS),
      .DATA_W   (DATA_W)
  ) u_host (
      .clk,
      `DPU0_LINK(),
      `DPU0_DMA(),
      .eth_rx_valid(host_rx_valid), .eth_rx_last(host_rx_last), .eth_rx_bytes(host_rx_bytes),
      .eth_rx_data (host_rx_data),  .eth_rx_pair(host_rx_fn),  .eth_rx_tag  ('0),
      .eth_rx_room (host_rx_room),
      // The eSwitch resets with the DPU's link, in the middle of a frame or not.
      .eth_rx_abort(!ecpf_rst_n),
      .eth_tx_valid(host_tx_valid), .eth_tx_last(host_tx_last), .eth_tx_bytes(host_tx_bytes),
      .eth_tx_data (host_tx_data),  .eth_tx_pair(host_tx_fn),  .eth_tx_ready(host_tx_ready),
      /* verilator lint_off PINCONNECTEMPTY */
      .eth_tx_tag   (),
      .table_rst    (),
      .cmd          (),
      /* verilator lint_on PINCONNECTEMPTY */
      .cmd_result   ('0),
      .flows_on     (1'b0),
      .flows_active (1'b0),
      .flows_lost   ('0),
      .busy         (host_busy)
  );

  dpu0_fns #(
      .ECPF     (1'b1),
      .NF       (1),
      .VPORTS   (VPORTS),
      .BAR0_W   (ECPF_BAR0_W),
      .CAPS_DW  (ECPF_CAPS_DW),
      .CAPS_DWS (ECPF_CAPS_DWS),
      .WINDOW_DW(ECPF_WINDOW_DW),
      .CAPS     (ECPF_CAPS),
      .VECTORS  (ECPF_MSIX_VECTORS),
      .DATA_W   (DATA_W)
  ) u_ecpf (
      .clk,
      `DPU0_LINK(ecpf_),
      `DPU0_DMA(mgr_),
      .eth_rx_valid(cpu_rx_valid), .eth_rx_last(cpu_rx_last), .eth_rx_bytes(cpu_rx_bytes),
      .eth_rx_data (cpu_rx_data),  .eth_rx_pair(3'd0),         .eth_rx_tag  (cpu_rx_tag),
      .eth_rx_room (cpu_rx_room),
      .eth_rx_abort(!ecpf_rst_n),
      .eth_tx_valid(cpu_tx_valid), .eth_tx_last(cpu_tx_last), .eth_tx_bytes(cpu_tx_bytes),
      .eth_tx_data (cpu_tx_data),  .eth_tx_tag (cpu_tx_tag),   .eth_tx_ready(cpu_tx_ready),
      /* verilator lint_off PINCONNECTEMPTY */
      .eth_tx_pair (),
      /* verilator lint_on PINCONNECTEMPTY */
      .table_rst,
      .cmd,
      .cmd_result,
      .flows_on,
      .flows_active,
      .flows_lost,
      .busy        (cpu_busy)
  );

  // The DPU's link has the exact table in memory too (dpu0_flows), beside the
  // manager's queues, whose DMA is mgr_*, of IDs 0 and 1.
  localparam logic [15:0] FLOWS_ID = 16'd2;

  logic                flows_arvalid, flows_arready, flows_rvalid, flows_wvalid, flows_wready;
  logic                flows_bvalid;
  logic [63:0]         flows_araddr, flows_waddr, flows_wstrb;
  logic [7:0]          flows_arlen;
  logic [DATA_W-1:0]   flows_wdata;

  dpu0_dma #(
      .DATA_W(DATA_W),
      .ID    (FLOWS_ID)
  ) u_dma (
      .clk,
      .rst_n    (ecpf_rst_n),
      .a_awvalid(mgr_m_axi_awvalid), .a_awready(mgr_m_axi_awready), .a_awaddr(mgr_m_axi_awaddr),
      .a_awlen  (mgr_m_axi_awlen),   .a_awid   (mgr_m_axi_awid),    .a_awuser(mgr_m_axi_awuser),
      .a_wvalid (mgr_m_axi_wvalid),  .a_wready (mgr_m_axi_wready),  .a_wdata (mgr_m_axi_wdata),
      .a_wstrb  (mgr_m_axi_wstrb),   .a_wlast  (mgr_m_axi_wlast),   .a_bvalid(mgr_m_axi_bvalid),
      .a_arvalid(mgr_m_axi_arvalid), .a_arready(mgr_m_axi_arready), .a_araddr(mgr_m_axi_araddr),
      .a_arlen  (mgr_m_axi_arlen),   .a_arid   (mgr_m_axi_arid),    .a_aruser(mgr_m_axi_aruser),
      .a_rvalid (mgr_m_axi_rvalid),  .a_rready (mgr_m_axi_rready),
      .b_wvalid (flows_wvalid),      .b_wready (flows_wready),      .b_waddr (flows_waddr),
      .b_wdata  (flows_wdata),       .b_wstrb  (flows_wstrb),       .b_bvalid(flows_bvalid),
      .b_arvalid(flows_arvalid),     .b_arready(flows_arready),     .b_araddr(flows_araddr),
      .b_arlen  (flows_arlen),       .b_rvalid (flows_rvalid),
      .m_awvalid(ecpf_m_axi_awvalid), .m_awready(ecpf_m_axi_awready), .m_awaddr(ecpf_m_axi_awaddr),
      .m_awlen  (ecpf_m_axi_awlen),   .m_awid   (ecpf_m_axi_awid),    .m_awuser(ecpf_m_axi_awuser),
      .m_wvalid (ecpf_m_axi_wvalid),  .m_wready (ecpf_m_axi_wready),  .m_wdata (ecpf_m_axi_wdata),
      .m_wstrb  (ecpf_m_axi_wstrb),   .m_wlast  (ecpf_m_axi_wlast),   .m_bvalid(ecpf_m_axi_bvalid),
      .m_bid    (ecpf_m_axi_bid),
      .m_arvalid(ecpf_m_axi_arvalid), .m_arready(ecpf_m_axi_arready), .m_araddr(ecpf_m_axi_araddr),
      .m_arlen  (ecpf_m_axi_arlen),   .m_arid   (ecpf_m_axi_arid),    .m_aruser(ecpf_m_axi_aruser),
      .m_rvalid (ecpf_m_axi_rvalid),  .m_rready (ecpf_m_axi_rready),  .m_rid   (ecpf_m_axi_rid)
  );

  // Every burst is INCR, as wide as the bus, and every response is taken.
  assign ecpf_m_axi_awsize  = mgr_m_axi_awsize;
  assign ecpf_m_axi_awburst = mgr_m_axi_awburst;
  assign ecpf_m_axi_arsize  = mgr_m_axi_arsize;
  assign ecpf_m_axi_arburst = mgr_m_axi_arburst;
  assign ecpf_m_axi_bready  = 1'b1;
  assign mgr_m_axi_bid      = ecpf_m_axi_bid;
  assign mgr_m_axi_bresp    = ecpf_m_axi_bresp;
  assign mgr_m_axi_rid      = ecpf_m_axi_rid;
  assign mgr_m_axi_rdata    = ecpf_m_axi_rdata;
  assign mgr_m_axi_rresp    = ecpf_m_axi_rresp;
  assign mgr_m_axi_rlast    = ecpf_m_axi_rlast;

  logic esw_busy;

  dpu0_esw #(
      .VPORTS(VPORTS)
  ) u_esw (
      .*,
      .flows_rdata(ecpf_m_axi_rdata),
      .flows_rerr (ecpf_m_axi_rresp[1]),
      .flows_rlast(ecpf_m_axi_rlast),
      .busy       (esw_busy)
  );

  logic unused;
  assign unused = ^{mgr_m_axi_bready};

  assign busy = host_busy || cpu_busy || esw_busy;

endmodule

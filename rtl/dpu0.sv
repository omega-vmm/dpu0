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
    input  logic [7:0] fn_active,
    input  logic [7:0] ecpf_fn_active,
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

  // The uplink is vport 0, the host's function f vport 1 + f.
  localparam int HOST_NF = 1 + TOTAL_VFS;
  localparam int VPORTS  = 1 + HOST_NF;

`define DPU0_LINK(p) \
    .rst_n(p``rst_n), .fn_active(p``fn_active), .s_axil_awvalid(p``s_axil_awvalid), \
    .s_axil_awready(p``s_axil_awready), .s_axil_awaddr(p``s_axil_awaddr), \
    .s_axil_wvalid(p``s_axil_wvalid), .s_axil_wready(p``s_axil_wready), \
    .s_axil_wdata(p``s_axil_wdata), .s_axil_wstrb(p``s_axil_wstrb), \
    .s_axil_bvalid(p``s_axil_bvalid), .s_axil_bready(p``s_axil_bready), \
    .s_axil_bresp(p``s_axil_bresp), .s_axil_arvalid(p``s_axil_arvalid), \
    .s_axil_arready(p``s_axil_arready), .s_axil_araddr(p``s_axil_araddr), \
    .s_axil_rvalid(p``s_axil_rvalid), .s_axil_rready(p``s_axil_rready), \
    .s_axil_rdata(p``s_axil_rdata), .s_axil_rresp(p``s_axil_rresp), \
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
    .m_axi_rresp(p``m_axi_rresp), .m_axi_rlast(p``m_axi_rlast), .irq_valid(p``irq_valid), \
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
  logic [2:0]         host_rx_fn, host_tx_fn;
  logic [6:0]         host_rx_bytes, host_tx_bytes, cpu_rx_bytes, cpu_tx_bytes;
  logic [511:0]       host_rx_data, host_tx_data, cpu_rx_data, cpu_tx_data;
  logic [31:0]        cpu_rx_tag, cpu_tx_tag;
  logic               host_busy, cpu_busy;

  // The flow table's registers, on the eSwitch manager.
  logic        table_rst, table_req, table_req_is_wr, table_rd_ack, table_wr_ack;
  logic [6:0]  table_addr;
  logic [31:0] table_wr_data, table_wr_biten, table_rd_data;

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
      .eth_rx_valid(host_rx_valid), .eth_rx_last(host_rx_last), .eth_rx_bytes(host_rx_bytes),
      .eth_rx_data (host_rx_data),  .eth_rx_pair(host_rx_fn),  .eth_rx_tag  ('0),
      .eth_rx_room (host_rx_room),
      .eth_tx_valid(host_tx_valid), .eth_tx_last(host_tx_last), .eth_tx_bytes(host_tx_bytes),
      .eth_tx_data (host_tx_data),  .eth_tx_pair(host_tx_fn),  .eth_tx_ready(host_tx_ready),
      /* verilator lint_off PINCONNECTEMPTY */
      .eth_tx_tag  (),
      /* verilator lint_on PINCONNECTEMPTY */
      /* verilator lint_off PINCONNECTEMPTY */
      .table_rst      (),
      .table_req      (),
      .table_req_is_wr(),
      .table_addr     (),
      .table_wr_data  (),
      .table_wr_biten (),
      /* verilator lint_on PINCONNECTEMPTY */
      .table_rd_ack   (1'b0),
      .table_rd_data  ('0),
      .table_wr_ack   (1'b0),
      .busy           (host_busy)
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
      .eth_rx_valid(cpu_rx_valid), .eth_rx_last(cpu_rx_last), .eth_rx_bytes(cpu_rx_bytes),
      .eth_rx_data (cpu_rx_data),  .eth_rx_pair(3'd0),         .eth_rx_tag  (cpu_rx_tag),
      .eth_rx_room (cpu_rx_room),
      .eth_tx_valid(cpu_tx_valid), .eth_tx_last(cpu_tx_last), .eth_tx_bytes(cpu_tx_bytes),
      .eth_tx_data (cpu_tx_data),  .eth_tx_tag (cpu_tx_tag),   .eth_tx_ready(cpu_tx_ready),
      /* verilator lint_off PINCONNECTEMPTY */
      .eth_tx_pair (),
      /* verilator lint_on PINCONNECTEMPTY */
      .table_rst,
      .table_req,
      .table_req_is_wr,
      .table_addr,
      .table_wr_data,
      .table_wr_biten,
      .table_rd_ack,
      .table_rd_data,
      .table_wr_ack,
      .busy        (cpu_busy)
  );

  logic esw_busy;

  dpu0_esw #(
      .VPORTS(VPORTS)
  ) u_esw (
      .*,
      .busy(esw_busy)
  );

  assign busy = host_busy || cpu_busy || esw_busy;

endmodule

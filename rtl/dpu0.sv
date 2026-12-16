`include "pcie_core.svh"

// dpu0: a DPU. The host's function is link 0's; the eSwitch manager is
// link ecpf's, on the DPU's own side. What each link keeps resets with it.
module dpu0 #(
    parameter int BAR0_W      = dpu0_pcie_pkg::BAR0_W,
    parameter int ECPF_BAR0_W = dpu0_pcie_pkg::ECPF_BAR0_W
) (
    input logic clk,
    input logic rst_n,
    input logic ecpf_rst_n,
    `PCIE_BAR0,
    `PCIE_BAR0_OF(ecpf_, ECPF_BAR0_W)
);

  localparam int REGS_W      = dpu0_regs_pkg::DPU0_REGS_MIN_ADDR_WIDTH;
  localparam int ECPF_REGS_W = dpu0_ecpf_regs_pkg::DPU0_ECPF_REGS_MIN_ADDR_WIDTH;

  logic              awvalid, awready, wvalid, wready, bvalid, bready;
  logic              arvalid, arready, rvalid, rready;
  logic [REGS_W-1:0] awaddr, araddr;
  logic [31:0]       wdata, rdata;
  logic [3:0]        wstrb;
  logic [1:0]        bresp, rresp;

  axil_demux #(
      .ADDR_W (BAR0_W + 3),
      .SLAVE_W(REGS_W)
  ) u_demux (
      .clk, .rst_n,
      .s_axil_awvalid, .s_axil_awready, .s_axil_awaddr, .s_axil_wvalid, .s_axil_wready,
      .s_axil_wdata, .s_axil_wstrb, .s_axil_bvalid, .s_axil_bready, .s_axil_bresp,
      .s_axil_arvalid, .s_axil_arready, .s_axil_araddr, .s_axil_rvalid, .s_axil_rready,
      .s_axil_rdata, .s_axil_rresp,
      .m_axil_awvalid(awvalid), .m_axil_awready(awready), .m_axil_awaddr(awaddr),
      .m_axil_wvalid (wvalid),  .m_axil_wready (wready),  .m_axil_wdata (wdata),
      .m_axil_wstrb  (wstrb),   .m_axil_bvalid (bvalid),  .m_axil_bready(bready),
      .m_axil_bresp  (bresp),   .m_axil_arvalid(arvalid), .m_axil_arready(arready),
      .m_axil_araddr (araddr),  .m_axil_rvalid (rvalid),  .m_axil_rready(rready),
      .m_axil_rdata  (rdata),   .m_axil_rresp  (rresp)
  );

  dpu0_regs u_regs (
      .clk,
      .rst           (!rst_n),
      .s_axil_awready(awready), .s_axil_awvalid(awvalid), .s_axil_awaddr(awaddr),
      .s_axil_awprot (3'b000),  .s_axil_wready (wready),  .s_axil_wvalid(wvalid),
      .s_axil_wdata  (wdata),   .s_axil_wstrb  (wstrb),   .s_axil_bready(bready),
      .s_axil_bvalid (bvalid),  .s_axil_bresp  (bresp),   .s_axil_arready(arready),
      .s_axil_arvalid(arvalid), .s_axil_araddr (araddr),  .s_axil_arprot(3'b000),
      .s_axil_rready (rready),  .s_axil_rvalid (rvalid),  .s_axil_rdata (rdata),
      .s_axil_rresp  (rresp)
  );

  logic                   e_awvalid, e_awready, e_wvalid, e_wready, e_bvalid, e_bready;
  logic                   e_arvalid, e_arready, e_rvalid, e_rready;
  logic [ECPF_REGS_W-1:0] e_awaddr, e_araddr;
  logic [31:0]            e_wdata, e_rdata;
  logic [3:0]             e_wstrb;
  logic [1:0]             e_bresp, e_rresp;

  axil_demux #(
      .ADDR_W (ECPF_BAR0_W + 3),
      .SLAVE_W(ECPF_REGS_W)
  ) u_ecpf_demux (
      .clk, .rst_n(ecpf_rst_n),
      .s_axil_awvalid(ecpf_s_axil_awvalid), .s_axil_awready(ecpf_s_axil_awready),
      .s_axil_awaddr (ecpf_s_axil_awaddr),  .s_axil_wvalid (ecpf_s_axil_wvalid),
      .s_axil_wready (ecpf_s_axil_wready),  .s_axil_wdata  (ecpf_s_axil_wdata),
      .s_axil_wstrb  (ecpf_s_axil_wstrb),   .s_axil_bvalid (ecpf_s_axil_bvalid),
      .s_axil_bready (ecpf_s_axil_bready),  .s_axil_bresp  (ecpf_s_axil_bresp),
      .s_axil_arvalid(ecpf_s_axil_arvalid), .s_axil_arready(ecpf_s_axil_arready),
      .s_axil_araddr (ecpf_s_axil_araddr),  .s_axil_rvalid (ecpf_s_axil_rvalid),
      .s_axil_rready (ecpf_s_axil_rready),  .s_axil_rdata  (ecpf_s_axil_rdata),
      .s_axil_rresp  (ecpf_s_axil_rresp),
      .m_axil_awvalid(e_awvalid), .m_axil_awready(e_awready), .m_axil_awaddr(e_awaddr),
      .m_axil_wvalid (e_wvalid),  .m_axil_wready (e_wready),  .m_axil_wdata (e_wdata),
      .m_axil_wstrb  (e_wstrb),   .m_axil_bvalid (e_bvalid),  .m_axil_bready(e_bready),
      .m_axil_bresp  (e_bresp),   .m_axil_arvalid(e_arvalid), .m_axil_arready(e_arready),
      .m_axil_araddr (e_araddr),  .m_axil_rvalid (e_rvalid),  .m_axil_rready(e_rready),
      .m_axil_rdata  (e_rdata),   .m_axil_rresp  (e_rresp)
  );

  dpu0_ecpf_regs u_ecpf_regs (
      .clk,
      .rst           (!ecpf_rst_n),
      .s_axil_awready(e_awready), .s_axil_awvalid(e_awvalid), .s_axil_awaddr(e_awaddr),
      .s_axil_awprot (3'b000),    .s_axil_wready (e_wready),  .s_axil_wvalid(e_wvalid),
      .s_axil_wdata  (e_wdata),   .s_axil_wstrb  (e_wstrb),   .s_axil_bready(e_bready),
      .s_axil_bvalid (e_bvalid),  .s_axil_bresp  (e_bresp),   .s_axil_arready(e_arready),
      .s_axil_arvalid(e_arvalid), .s_axil_araddr (e_araddr),  .s_axil_arprot(3'b000),
      .s_axil_rready (e_rready),  .s_axil_rvalid (e_rvalid),  .s_axil_rdata (e_rdata),
      .s_axil_rresp  (e_rresp)
  );

endmodule

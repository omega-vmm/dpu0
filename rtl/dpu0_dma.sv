// Two requesters' AXI bursts on one port: a's as they are, and b's, reads
// and one-beat writes of function 0, with ID ID. What is asked for is held a
// cycle, a's first; and a write's beats go in the order of the addresses.
module dpu0_dma #(
    parameter int          DATA_W,
    parameter logic [15:0] ID
) (
    input  logic                clk,
    input  logic                rst_n,

    input  logic                a_awvalid,
    output logic                a_awready,
    input  logic [63:0]         a_awaddr,
    input  logic [7:0]          a_awlen,
    input  logic [15:0]         a_awid,
    input  pcie_pkg::fn_t       a_awuser,
    input  logic                a_wvalid,
    output logic                a_wready,
    input  logic [DATA_W-1:0]   a_wdata,
    input  logic [DATA_W/8-1:0] a_wstrb,
    input  logic                a_wlast,
    output logic                a_bvalid,
    input  logic                a_arvalid,
    output logic                a_arready,
    input  logic [63:0]         a_araddr,
    input  logic [7:0]          a_arlen,
    input  logic [15:0]         a_arid,
    input  pcie_pkg::fn_t       a_aruser,
    output logic                a_rvalid,
    input  logic                a_rready,

    // b takes every beat it has read, and hears of each write done.
    input  logic                b_wvalid,
    output logic                b_wready,
    input  logic [63:0]         b_waddr,
    input  logic [DATA_W-1:0]   b_wdata,
    input  logic [DATA_W/8-1:0] b_wstrb,
    output logic                b_bvalid,
    input  logic                b_arvalid,
    output logic                b_arready,
    input  logic [63:0]         b_araddr,
    input  logic [7:0]          b_arlen,
    output logic                b_rvalid,

    output logic                m_awvalid,
    input  logic                m_awready,
    output logic [63:0]         m_awaddr,
    output logic [7:0]          m_awlen,
    output logic [15:0]         m_awid,
    output pcie_pkg::fn_t       m_awuser,
    output logic                m_wvalid,
    input  logic                m_wready,
    output logic [DATA_W-1:0]   m_wdata,
    output logic [DATA_W/8-1:0] m_wstrb,
    output logic                m_wlast,
    input  logic                m_bvalid,
    input  logic [15:0]         m_bid,
    output logic                m_arvalid,
    input  logic                m_arready,
    output logic [63:0]         m_araddr,
    output logic [7:0]          m_arlen,
    output logic [15:0]         m_arid,
    output pcie_pkg::fn_t       m_aruser,
    input  logic                m_rvalid,
    output logic                m_rready,
    input  logic [15:0]         m_rid
);

  localparam int DEPTH = 8;

  // Reads.
  logic ar_free;

  assign ar_free   = !m_arvalid || m_arready;
  assign a_arready = ar_free;
  assign b_arready = ar_free && !a_arvalid;
  assign a_rvalid  = m_rvalid && m_rid != ID;
  assign b_rvalid  = m_rvalid && m_rid == ID;
  assign m_rready  = m_rid == ID || a_rready;

  always_ff @(posedge clk) begin
    if (ar_free) begin
      m_araddr <= a_arvalid ? a_araddr : b_araddr;
      m_arlen  <= a_arvalid ? a_arlen : b_arlen;
      m_arid   <= a_arvalid ? a_arid : ID;
      m_aruser <= a_arvalid ? a_aruser : '0;
    end
    if (!rst_n) m_arvalid <= 1'b0;
    else if (ar_free) m_arvalid <= a_arvalid || b_arvalid;
  end

  // Writes: b's data waits, held here, for its turn.
  logic                       aw_free, room, a_aw, b_aw, push, pop, next, held_q;
  logic [$clog2(DEPTH+1)-1:0] count;
  logic [DATA_W-1:0]          held_data_q;
  logic [DATA_W/8-1:0]        held_strb_q;

  assign room      = count != ($clog2(DEPTH + 1))'(DEPTH);
  assign aw_free   = (!m_awvalid || m_awready) && room;
  assign a_awready = aw_free;
  assign b_wready  = aw_free && !a_awvalid && !held_q;
  assign a_aw      = a_awvalid && a_awready;
  assign b_aw      = b_wvalid && b_wready;
  assign push      = a_aw || b_aw;

  fifo #(
      .T    (logic),
      .DEPTH(DEPTH)
  ) u_order (
      .clk,
      .rst_n,
      .push,
      .wdata(b_aw),
      .pop,
      .head (next),
      .count
  );

  assign m_wvalid = count != '0 && (next || a_wvalid);
  assign m_wdata  = next ? held_data_q : a_wdata;
  assign m_wstrb  = next ? held_strb_q : a_wstrb;
  assign m_wlast  = next || a_wlast;
  assign a_wready = count != '0 && !next && m_wready;
  assign pop      = m_wvalid && m_wready && m_wlast;
  assign a_bvalid = m_bvalid && m_bid != ID;
  assign b_bvalid = m_bvalid && m_bid == ID;

  always_ff @(posedge clk) begin
    if (b_aw) begin
      held_data_q <= b_wdata;
      held_strb_q <= b_wstrb;
    end
    if (push) begin
      m_awaddr <= a_awvalid ? a_awaddr : b_waddr;
      m_awlen  <= a_awvalid ? a_awlen : '0;
      m_awid   <= a_awvalid ? a_awid : ID;
      m_awuser <= a_awvalid ? a_awuser : '0;
    end
    if (!rst_n) begin
      m_awvalid <= 1'b0;
      held_q    <= 1'b0;
    end else begin
      if (push) m_awvalid <= 1'b1;
      else if (m_awready) m_awvalid <= 1'b0;
      if (b_aw) held_q <= 1'b1;
      else if (pop && next) held_q <= 1'b0;
    end
  end

endmodule

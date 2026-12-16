// The eSwitch. Vport 0 is the uplink, eth_*; vport 1 + f is the host's
// function f, host_*; the eSwitch manager's queue pair v, rep_*, is vport
// v's representor. With no rules, as a BlueField's slow path, a frame from
// a vport goes to its representor, and a frame a representor sends goes
// out its vport.
//
// The representors take frames from the host and the uplink a frame at a
// time, from each in turn; every other path is direct. A link reset in the
// middle of a frame leaves its start to run into the next frame to the same
// place.
module dpu0_esw (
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

    output logic        rep_rx_valid,
    output logic        rep_rx_last,
    output logic [2:0]  rep_rx_bytes,
    output logic [31:0] rep_rx_data,
    output logic [2:0]  rep_rx_vport,
    input  logic        rep_tx_valid,
    input  logic        rep_tx_last,
    input  logic [2:0]  rep_tx_bytes,
    input  logic [31:0] rep_tx_data,
    input  logic [2:0]  rep_tx_vport,
    output logic        rep_tx_ready,

    output logic        busy
);

  // A representor's frame goes out its vport, which always takes it.
  assign rep_tx_ready  = 1'b1;
  assign eth_tx_valid  = rep_tx_valid && rep_tx_vport == 3'd0;
  assign eth_tx_last   = rep_tx_last;
  assign eth_tx_bytes  = rep_tx_bytes;
  assign eth_tx_data   = rep_tx_data;
  assign host_rx_valid = rep_tx_valid && rep_tx_vport != 3'd0;
  assign host_rx_last  = rep_tx_last;
  assign host_rx_bytes = rep_tx_bytes;
  assign host_rx_data  = rep_tx_data;
  assign host_rx_fn    = rep_tx_vport - 3'd1;

  // The source of the representors' frame: owner_q's until its last beat,
  // then whichever has one, the other first.
  typedef enum logic [1:0] {S_NONE, S_HOST, S_UPLINK} src_t;

  src_t owner_q, owner;
  logic last_host_q;

  always_comb begin
    owner = owner_q;
    if (owner_q == S_NONE) begin
      if (host_tx_valid && (!eth_rx_valid || !last_host_q)) owner = S_HOST;
      else if (eth_rx_valid) owner = S_UPLINK;
    end
  end

  assign host_tx_ready = owner == S_HOST;
  assign eth_rx_ready  = owner == S_UPLINK;

  always_comb begin
    case (owner)
      S_HOST: begin
        rep_rx_valid = host_tx_valid;
        rep_rx_last  = host_tx_last;
        rep_rx_bytes = host_tx_bytes;
        rep_rx_data  = host_tx_data;
        rep_rx_vport    = host_tx_fn + 3'd1;
      end
      S_UPLINK: begin
        rep_rx_valid = eth_rx_valid;
        rep_rx_last  = eth_rx_last;
        rep_rx_bytes = eth_rx_bytes;
        rep_rx_data  = eth_rx_data;
        rep_rx_vport    = 3'd0;
      end
      default: begin
        rep_rx_valid = 1'b0;
        rep_rx_last  = 1'b0;
        rep_rx_bytes = '0;
        rep_rx_data  = '0;
        rep_rx_vport    = '0;
      end
    endcase
  end

  assign busy = owner_q != S_NONE;

  always_ff @(posedge clk) begin
    if (!ecpf_rst_n || (!rst_n && owner_q == S_HOST)) begin
      owner_q     <= S_NONE;
      last_host_q <= 1'b0;
    end else if (rep_rx_valid) begin
      owner_q <= rep_rx_last ? S_NONE : owner;
      if (rep_rx_last) last_host_q <= owner == S_HOST;
    end
  end

endmodule

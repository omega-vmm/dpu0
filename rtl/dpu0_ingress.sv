// A vport's frames into the eSwitch. The first HEAD_DWS DWs of each are
// held while dpu0_table looks up the key they give (dpu0_pkg); the frame
// then goes out on out_* to the vport of the rule it hit, or on a miss,
// with out_rep, to its own vport's representor; or a rule drops it. Each
// frame that hit a rule is counted on count_*.
module dpu0_ingress
  import dpu0_pkg::*;
(
    input  logic             clk,
    input  logic             rst_n,

    input  logic             in_valid,
    input  logic             in_last,
    input  logic [2:0]       in_bytes,
    input  logic [31:0]      in_data,
    input  logic [2:0]       in_vport,
    output logic             in_ready,

    output logic             lookup,
    output logic [KEY_W-1:0] key,
    input  logic             granted,
    input  logic             hit,
    input  logic [IDX_W-1:0] hit_index,
    input  action_t          hit_action,

    output logic             out_valid,
    output logic             out_last,
    output logic [2:0]       out_bytes,
    output logic [31:0]      out_data,
    output logic             out_rep,
    output logic [2:0]       out_vport,
    input  logic             out_ready,

    output logic             count,
    output logic [IDX_W-1:0] count_index,
    output logic [15:0]      count_bytes,

    output logic             busy
);

  localparam int HW = $clog2(HEAD_DWS + 1);

  typedef enum logic [1:0] {I_HEAD, I_LOOKUP, I_SEND, I_DROP} state_t;

  state_t           state_q;
  logic [31:0]      head_q[HEAD_DWS];
  logic [2:0]       hbytes_q[HEAD_DWS];
  logic [HW-1:0]    n_q, rd_q;  // DWs held, and sent
  logic             held_last_q;  // the frame's last DW is held
  logic [2:0]       vport_q;
  logic [15:0]      len_q;
  logic             hit_q;
  logic [IDX_W-1:0] index_q;

  // The frame's bytes held, zero past its end.
  function automatic logic [7:0] b(int i);
    return head_q[i/4][8*(i%4)+:8];
  endfunction

  logic ipv4, first, frag, l4;
  logic [7:0] k[32];

  assign ipv4  = len_q >= 16'd34 && b(12) == 8'h08 && b(13) == 8'h00 && b(14)[7:4] == 4'd4;
  // Fragment offset zero; with More Fragments, a fragment.
  assign first = b(20)[4:0] == '0 && b(21) == '0;
  assign frag  = ipv4 && (b(20)[5] || !first);
  assign l4    = ipv4 && len_q >= 16'd38 && b(14)[3:0] == 4'd5 && first &&
                 (b(23) == 8'd6 || b(23) == 8'd17);

  always_comb begin
    for (int i = 0; i < 32; i++) k[i] = '0;
    k[0] = 8'(vport_q);
    k[1] = (ipv4 ? KEY_IPV4 : 8'h00) | (l4 ? KEY_L4 : 8'h00) | (frag ? KEY_FRAG : 8'h00) |
           (frag && first ? KEY_FIRST_FRAG : 8'h00);
    for (int i = 0; i < 14; i++) k[2+i] = b(i);
    if (ipv4) begin
      k[16] = b(23);
      for (int i = 0; i < 8; i++) k[20+i] = b(26 + i);
    end
    if (l4) for (int i = 0; i < 4; i++) k[28+i] = b(34 + i);
    for (int i = 0; i < 32; i++) key[8*i+:8] = k[i];
  end

  // Beats taken in: into the head, through to out, or dropped.
  logic held, from_head, take, sent, done;
  logic [15:0] len;

  assign from_head = state_q == I_SEND && rd_q != n_q;
  assign lookup    = state_q == I_LOOKUP;
  assign in_ready  = state_q == I_HEAD ||
                     (state_q == I_DROP && !held_last_q) ||
                     (state_q == I_SEND && !from_head && !held_last_q && out_ready);
  assign take      = in_valid && in_ready;
  assign held      = state_q == I_HEAD && take;
  assign len       = len_q + (take ? 16'(in_bytes) : 16'd0);

  assign out_valid = state_q == I_SEND && (from_head || (!held_last_q && in_valid));
  assign out_last  = from_head ? held_last_q && rd_q == n_q - 1'b1 : in_last;
  assign out_bytes = from_head ? hbytes_q[rd_q] : in_bytes;
  assign out_data  = from_head ? head_q[rd_q] : in_data;
  assign sent      = out_valid && out_ready;
  assign done      = (sent && out_last) ||
                     (state_q == I_DROP && (held_last_q || (take && in_last)));
  assign busy      = state_q != I_HEAD || n_q != '0;

  always_ff @(posedge clk) begin
    count <= 1'b0;
    if (!rst_n) begin
      state_q     <= I_HEAD;
      n_q         <= '0;
      rd_q        <= '0;
      held_last_q <= 1'b0;
      len_q       <= '0;
      for (int i = 0; i < HEAD_DWS; i++) head_q[i] <= '0;
    end else begin
      if (take) len_q <= len;
      if (held) begin
        head_q[n_q]   <= in_data & ({32{1'b1}} >> (8 * (4 - int'(in_bytes))));
        hbytes_q[n_q] <= in_bytes;
        n_q           <= n_q + 1'b1;
        if (n_q == '0) vport_q <= in_vport;
        if (in_last) held_last_q <= 1'b1;
        if (in_last || n_q == HW'(HEAD_DWS - 1)) state_q <= I_LOOKUP;
      end
      if (lookup && granted) begin
        hit_q     <= hit;
        index_q   <= hit_index;
        out_rep   <= !hit;
        out_vport <= hit ? hit_action.vport : vport_q;
        state_q   <= hit && hit_action.drop ? I_DROP : I_SEND;
      end
      if (sent && from_head) rd_q <= rd_q + 1'b1;
      if (done) begin
        count       <= hit_q;
        count_index <= index_q;
        count_bytes <= len;
        state_q     <= I_HEAD;
        n_q         <= '0;
        rd_q        <= '0;
        held_last_q <= 1'b0;
        len_q       <= '0;
        for (int i = 0; i < HEAD_DWS; i++) head_q[i] <= '0;
      end
    end
  end

endmodule

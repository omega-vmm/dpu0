// The eSwitch's parser: a frame's key (dpu0_pkg) from its first beat, `len`
// bytes long, and the vport it came in on. It parses Ethernet, then IPv4,
// then TCP or UDP.
module dpu0_parser
  import dpu0_pkg::*;
(
    input  logic [511:0]     head,
    input  logic [LEN_W-1:0] len,
    input  logic [2:0]       vport,
    output logic [KEY_W-1:0] key
);

  function automatic logic [7:0] b(int i);
    return head[8*i+:8];
  endfunction

  logic ipv4, first, frag, l4;
  logic [7:0] k[32];

  assign ipv4  = len >= LEN_W'(34) && b(12) == 8'h08 && b(13) == 8'h00 && b(14)[7:4] == 4'd4;
  // Fragment offset zero; with More Fragments, a fragment.
  assign first = b(20)[4:0] == '0 && b(21) == '0;
  assign frag  = ipv4 && (b(20)[5] || !first);
  assign l4    = ipv4 && len >= LEN_W'(38) && b(14)[3:0] == 4'd5 && first &&
                 (b(23) == 8'd6 || b(23) == 8'd17);

  always_comb begin
    for (int i = 0; i < 32; i++) k[i] = '0;
    k[0] = 8'(vport);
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

  logic unused;
  assign unused = ^head[511:8*38];

endmodule

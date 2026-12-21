// The eSwitch's parser: a frame's key (dpu0_pkg) from its first beat, `len`
// bytes long, and the vport it came in on. It parses Ethernet, then IPv4
// and TCP or UDP, or ARP. tcp_ctl marks a TCP segment with SYN, FIN or RST
// set, or too short for its flags: one that conntrack must see.
module dpu0_parser
  import dpu0_pkg::*;
(
    input  logic [511:0]     head,
    input  logic [LEN_W-1:0] len,
    input  logic [2:0]       vport,
    output logic [KEY_W-1:0] key,
    output logic             tcp_ctl
);

  function automatic logic [7:0] b(int i);
    return head[8*i+:8];
  endfunction

  logic ipv4, first, frag, l4, arp;
  logic [7:0] k[KEY_LEN];

  assign ipv4  = len >= LEN_W'(34) && b(12) == 8'h08 && b(13) == 8'h00 && b(14)[7:4] == 4'd4;
  // Fragment offset zero; with More Fragments, a fragment.
  assign first = b(20)[4:0] == '0 && b(21) == '0;
  assign frag  = ipv4 && (b(20)[5] || !first);
  assign l4    = ipv4 && len >= LEN_W'(38) && b(14)[3:0] == 4'd5 && first &&
                 (b(23) == 8'd6 || b(23) == 8'd17);
  assign tcp_ctl = l4 && b(23) == 8'd6 && (len < LEN_W'(48) || (b(47) & 8'h07) != '0);
  // Ethernet hardware addresses, 6 bytes, and IPv4 protocol addresses, 4.
  assign arp   = len >= LEN_W'(42) && b(12) == 8'h08 && b(13) == 8'h06 && b(14) == 8'h00 &&
                 b(15) == 8'h01 && b(16) == 8'h08 && b(17) == 8'h00 && b(18) == 8'd6 &&
                 b(19) == 8'd4;

  always_comb begin
    for (int i = 0; i < KEY_LEN; i++) k[i] = '0;
    k[KEY_VPORT] = 8'(vport);
    k[KEY_FLAGS] = (ipv4 ? KEY_IPV4 : 8'h00) | (l4 ? KEY_L4 : 8'h00) | (frag ? KEY_FRAG : 8'h00) |
                   (frag && first ? KEY_FIRST_FRAG : 8'h00) | (arp ? KEY_ARP : 8'h00);
    for (int i = 0; i < 6; i++) begin
      k[KEY_DST_MAC+i] = b(i);
      k[KEY_SRC_MAC+i] = b(6 + i);
    end
    k[KEY_ETHERTYPE]   = b(12);
    k[KEY_ETHERTYPE+1] = b(13);
    if (ipv4) begin
      k[KEY_IP_PROTO] = b(23);
      for (int i = 0; i < 4; i++) begin
        k[KEY_IP_SRC+i] = b(26 + i);
        k[KEY_IP_DST+i] = b(30 + i);
      end
    end
    if (l4) begin
      for (int i = 0; i < 2; i++) begin
        k[KEY_SRC_PORT+i] = b(34 + i);
        k[KEY_DST_PORT+i] = b(36 + i);
      end
    end
    if (arp) begin
      k[KEY_IP_PROTO] = b(21);
      for (int i = 0; i < 4; i++) begin
        k[KEY_IP_SRC+i] = b(28 + i);
        k[KEY_IP_DST+i] = b(38 + i);
      end
    end
    for (int i = 0; i < KEY_LEN; i++) key[8*i+:8] = k[i];
  end

  logic unused;
  assign unused = ^head[511:8*48];

endmodule

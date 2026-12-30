// The eSwitch's keysets: the value that a frame is looked up by in the exact
// table (dpu0_exact), bits of bytes picked from its key. Each program of the
// parser's (dpu0_parser), whose key has its own bytes, has KEYSETS of them,
// and they go in and out of use with it: set and del write one of the program
// not in use, and commit swaps the two.
//
// It takes a frame a cycle, its key, the program it was parsed by and the
// keyset it goes by, and has its value two cycles after. From reset, keyset
// KEYSET_CT of each program is a connection's, its IPv4 protocol, addresses
// and ports, and the rest pick nothing.
module dpu0_keysets
  import dpu0_pkg::*;
(
    input  logic                      clk,
    input  logic                      rst,

    input  logic                      commit,
    input  logic                      set,
    input  logic                      del,
    input  logic [KEYSET_W-1:0]       entry,
    input  keyset_t                   picks,

    input  logic                      prog,
    input  logic [KEYSET_W-1:0]       keyset,
    input  logic [KEY_W-1:0]          key,
    output logic [EXACT_LEN-1:0][7:0] value
);

  function automatic keyset_t connection();
    connection    = '0;
    connection[0] = '{mask: '1, from: KEY_AW'(KEY_IP_PROTO)};
    for (int i = 0; i < 12; i++) begin
      connection[1+i] = '{mask: '1, from: KEY_AW'(KEY_IP_SRC + i)};
    end
  endfunction

  if (EXACT_LEN < 13 || EXACT_LEN > KEY_LEN) begin : g_check
    $error("EXACT_BYTES is %0d, not from 13 to KEY_BYTES", EXACT_LEN);
  end

  keyset_t [KEYSETS-1:0]   sets_q[2];
  logic                    use_q;
  keyset_t                 by_q;
  logic [KEY_LEN-1:0][7:0] key_q;

  always_ff @(posedge clk) begin
    by_q  <= sets_q[prog][keyset];
    key_q <= key;
    for (int i = 0; i < EXACT_LEN; i++) begin
      value[i] <= key_q[by_q[i].from] & by_q[i].mask;
    end

    if (rst) begin
      use_q <= 1'b0;
      for (int p = 0; p < 2; p++) begin
        sets_q[p]            <= '0;
        sets_q[p][KEYSET_CT] <= connection();
      end
    end else begin
      if (commit) use_q <= !use_q;
      if (set) sets_q[!use_q][entry] <= picks;
      if (del) sets_q[!use_q][entry] <= '0;
    end
  end

endmodule

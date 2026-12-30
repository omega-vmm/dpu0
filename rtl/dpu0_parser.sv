// The eSwitch's parser: a frame's key (dpu0_pkg) from its first beat, `len`
// bytes long, by a program loaded at run time, as P4's parsers compile to. A
// program is PARSE_ROWS rows (row_t), a ternary table of the state the parser
// is in and four bytes of the header it is at; the lowest numbered row that
// matches says what of the header goes in the key, and where the next header
// is. A frame goes through PARSE_STEPS of them, or until a row is done or
// none matches, and has the key it has by then. A header past the first
// beat, or the frame's end, is zeros, and a row that needs it does not match.
//
// It takes a frame a cycle, a step of it PARSE_CYCLES cycles: to match the
// rows, to find the first that does, to read it, to see what of it each byte of the key
// takes, and to take it. key and tcp_ctl are
// those of the frame PARSE_CYCLES * PARSE_STEPS cycles before, and vport that
// frame's, given then.
//
// There are two programs. A frame keeps to that in use as it comes in, and
// set and del write the other, which commit puts in use from the next cycle's
// frame on, so that no frame sees a program half written. The rows of the one
// commit takes out are not to be written until the frames before it are
// through. prog is the program a frame kept to, and
// layers where the headers are that its rows marked. From reset, that in use is default_row's: Ethernet, then IPv4 and
// TCP or UDP, or ARP. Its tcp_ctl marks a TCP segment with SYN, FIN or RST
// set, or too short for its flags: one that conntrack must see.
module dpu0_parser
  import dpu0_pkg::*;
#(
    localparam int ROW_W = $clog2(PARSE_ROWS)
) (
    input  logic             clk,
    input  logic             rst,

    input  logic             commit,
    input  sel_t             sel,
    input  logic             set,
    input  logic             del,
    input  logic [ROW_W-1:0] entry,
    input  row_t             row,

    input  logic [511:0]     head,
    input  logic [LEN_W-1:0] len,
    input  logic [2:0]       vport,
    output logic [KEY_W-1:0] key,
    output logic             tcp_ctl,
    output logic             prog,
    output layers_t          layers
);

  // The states of the program from reset, and the bytes each matches, the
  // first of them in the low bits.
  localparam logic [3:0] ETHERNET = 4'd0, IPV4 = 4'd1, TCP = 4'd2, UDP = 4'd3, ARP = 4'd4;
  localparam sel_t SEL_ETHERNET = {5'd15, 5'd14, 5'd13, 5'd12};
  localparam sel_t SEL_IPV4     = {5'd9, 5'd7, 5'd6, 5'd0};
  localparam sel_t SEL_TCP      = {5'd13, 5'd13, 5'd13, 5'd13};
  localparam sel_t SEL_ARP      = {5'd3, 5'd2, 5'd1, 5'd0};

  function automatic row_t default_row(int i);
    row_t r;
    r       = '0;
    r.valid = 1'b1;
    r.done  = 1'b1;
    case (i)
      0, 1, 2: begin
        r.state     = ETHERNET;
        r.fields[0] = field(5'd0, KEY_AW'(KEY_DST_MAC), 6'd6);
        r.fields[1] = field(5'd6, KEY_AW'(KEY_SRC_MAC), 6'd6);
        r.fields[2] = field(5'd12, KEY_AW'(KEY_ETHERTYPE), 6'd2);
      end
      3, 4, 5, 6, 7, 8, 9: begin
        r.state     = IPV4;
        r.mark      = 2'd1;
        r.fields[0] = field(5'd9, KEY_AW'(KEY_IP_PROTO), 6'd1);
        r.fields[1] = field(5'd12, KEY_AW'(KEY_IP_SRC), 6'd4);
        r.fields[2] = field(5'd16, KEY_AW'(KEY_IP_DST), 6'd4);
      end
      10, 11, 12: begin
        r.mark      = 2'd2;
        r.fields[0] = field(5'd0, KEY_AW'(KEY_SRC_PORT), 6'd2);
        r.fields[1] = field(5'd2, KEY_AW'(KEY_DST_PORT), 6'd2);
      end
      default: ;
    endcase
    case (i)
      // IPv4, whole.
      0: begin
        r.value = {8'h00, 8'h40, 8'h00, 8'h08};
        r.mask  = {8'h00, 8'hf0, 8'hff, 8'hff};
        r.need  = 7'd34;
        r.flags = 16'(KEY_IPV4);
        r.done  = 1'b0;
        r.next  = IPV4;
        r.advance = 6'd14;
        r.sel   = SEL_IPV4;
      end
      // ARP for Ethernet, whole, to its protocol's type.
      1: begin
        r.value = {8'h01, 8'h00, 8'h06, 8'h08};
        r.mask  = '1;
        r.need  = 7'd42;
        r.done  = 1'b0;
        r.next  = ARP;
        r.advance = 6'd16;
        r.sel   = SEL_ARP;
      end
      // TCP and UDP, without options and with their ports: no fragment, and
      // then a first.
      3, 4, 5, 6: begin
        r.value = {i == 3 || i == 5 ? 8'd6 : 8'd17, 8'h00, i < 5 ? 8'h00 : 8'h20, 8'h05};
        r.mask  = {8'hff, 8'hff, 8'h3f, 8'h0f};
        r.need  = 7'd24;
        r.flags = 16'(i < 5 ? KEY_L4 : KEY_L4 | KEY_FRAG | KEY_FIRST_FRAG);
        r.done  = 1'b0;
        r.next  = i == 3 || i == 5 ? TCP : UDP;
        r.advance = 6'd20;
        r.sel   = SEL_TCP;
      end
      // Other IPv4: no fragment, a first, and the rest.
      7: r.mask = {8'h00, 8'hff, 8'h3f, 8'h00};
      8: begin
        r.value = {8'h00, 8'h00, 8'h20, 8'h00};
        r.mask  = {8'h00, 8'hff, 8'h3f, 8'h00};
        r.flags = 16'(KEY_FRAG | KEY_FIRST_FRAG);
      end
      9: r.flags = 16'(KEY_FRAG);
      // TCP without SYN, FIN and RST, and other TCP.
      10: begin
        r.state = TCP;
        r.mask  = {8'h00, 8'h00, 8'h00, 8'h07};
        r.need  = 7'd14;
      end
      11: begin
        r.state = TCP;
        r.slow  = 1'b1;
      end
      12: r.state = UDP;
      13: begin
        r.state     = ARP;
        r.value     = {8'h04, 8'h06, 8'h00, 8'h08};
        r.mask      = '1;
        r.flags     = 16'(KEY_ARP);
        r.fields[0] = field(5'd5, KEY_AW'(KEY_IP_PROTO), 6'd1);
        r.fields[1] = field(5'd12, KEY_AW'(KEY_IP_SRC), 6'd4);
        r.fields[2] = field(5'd22, KEY_AW'(KEY_IP_DST), 6'd4);
      end
      default: if (i != 2) r = '0;
    endcase
    return r;
  endfunction

  // The programs, that in use, and the first header's sel. A row is written a
  // cycle late, and reset by a register of its own, for the many it goes to:
  // no command or frame is so soon after as to see it.
  row_t [PARSE_ROWS-1:0]                 rows_q[2];
  logic                                  use_q;
  sel_t                                  sel_q;
  row_t                                  row_q;
  logic [1:0][PARSE_ROWS-1:0]            set_q, del_q;
  (* keep *) logic [1:0][PARSE_ROWS-1:0] rst_q;

  always_ff @(posedge clk) begin
    row_q <= row;
    for (int p = 0; p < 2; p++) begin
      for (int i = 0; i < PARSE_ROWS; i++) begin
        set_q[p][i] <= set && use_q != 1'(p) && entry == ROW_W'(i);
        del_q[p][i] <= del && use_q != 1'(p) && entry == ROW_W'(i);
        rst_q[p][i] <= rst;
        if (set_q[p][i]) rows_q[p][i] <= row_q;
        if (del_q[p][i]) rows_q[p][i].valid <= 1'b0;
        if (rst_q[p][i]) begin
          if (p == 0) rows_q[p][i] <= default_row(i);
          else rows_q[p][i].valid <= 1'b0;
        end
      end
    end
    if (rst) begin
      use_q <= 1'b0;
      sel_q <= SEL_ETHERNET;
    end else if (commit) begin
      use_q <= !use_q;
      sel_q <= sel;
    end
  end

  // A frame before each step: its bytes from the header it is at, those it
  // has left of the first beat, and its key so far.
  typedef struct packed {
    logic                    prog;
    logic                    done;
    logic [3:0]              state;
    sel_t                    sel;
    logic [BEAT-1:0][7:0]    head;
    logic [6:0]              left;
    logic [KEY_LEN-1:0][7:0] key;
    logic                    slow;
    logic [5:0]              at;
    layers_t                 layers;
  } step_t;

  step_t at[PARSE_STEPS+1];
  // head and len are in registers of the caller's; the program is that in
  // use as they were put there.
  logic  in_use_q;
  sel_t  in_sel_q;

  always_ff @(posedge clk) begin
    in_use_q <= use_q;
    in_sel_q <= sel_q;
  end

  always_comb begin
    at[0]      = '0;
    at[0].prog = in_use_q;
    at[0].sel  = in_sel_q;
    at[0].head = head;
    at[0].layers[0].valid = 1'b1;
    at[0].left = len > LEN_W'(BEAT) ? 7'(BEAT) : 7'(len);
  end

  for (genvar s = 0; s < PARSE_STEPS; s++) begin : g_step
    step_t                   a, b_q, f_q, c_q, d_q, n;
    logic [PARSE_ROWS-1:0]   match_q, first, first_q;
    logic [3:0][7:0]         bytes;
    /* verilator lint_off UNUSEDSIGNAL */
    row_t                    found, r;  // r without what it matched by
    /* verilator lint_on UNUSEDSIGNAL */
    // What a key's byte takes: the header's byte `from`, if any.
    logic [KEY_LEN-1:0]      take, take_q;
    logic [KEY_LEN-1:0][4:0] from, from_q;
    logic [6:0]              by, by_q;
    logic [15:0]             flags_q;

    assign a = at[s];

    always_comb for (int i = 0; i < 4; i++) bytes[i] = a.head[{1'b0, a.sel[i]}];

    always_ff @(posedge clk) begin
      b_q <= a;
      for (int i = 0; i < PARSE_ROWS; i++) begin
        match_q[i] <= !a.done && rows_q[a.prog][i].valid && rows_q[a.prog][i].state == a.state &&
                      a.left >= rows_q[a.prog][i].need &&
                      ((bytes ^ rows_q[a.prog][i].value) & rows_q[a.prog][i].mask) == '0;
      end
    end

    // The first that matches: none before it does.
    for (genvar i = 0; i < PARSE_ROWS; i++) begin : g_first
      assign first[i] = match_q[i] && (match_q & ((PARSE_ROWS'(1) << i) - 1'b1)) == '0;
    end

    always_comb begin
      found = '0;
      for (int i = 0; i < PARSE_ROWS; i++) begin
        found |= {$bits(row_t) {first_q[i]}} & rows_q[f_q.prog][i];
      end
    end

    always_ff @(posedge clk) begin
      f_q     <= b_q;
      first_q <= first;
      c_q     <= f_q;
      r       <= found;
    end

    always_comb begin
      by   = 7'(r.advance) + (r.ihl ? 7'({c_q.head[0][3:0], 2'b00}) : 7'd0);
      take = '0;
      from = '0;
      for (int k = 0; k < KEY_LEN; k++) begin
        for (int f = 0; f < PARSE_FIELDS; f++) begin
          if ((KEY_AW+1)'(k) >= (KEY_AW+1)'(r.fields[f].dst) &&
              (KEY_AW+1)'(k) < r.fields[f].upto) begin
            take[k] = 1'b1;
            from[k] |= 5'(k) + r.fields[f].by;
          end
        end
      end
    end

    always_ff @(posedge clk) begin
      d_q       <= c_q;
      d_q.done  <= c_q.done || !r.valid || r.done;
      d_q.state <= r.next;
      d_q.sel   <= r.sel;
      d_q.slow  <= c_q.slow || r.slow;
      if (r.valid && r.mark != '0) d_q.layers[r.mark] <= '{valid: 1'b1, at: c_q.at};
      by_q      <= by;
      take_q    <= take;
      from_q    <= from;
      flags_q   <= r.flags;
    end

    always_comb begin
      n      = d_q;
      n.head = d_q.head >> {by_q, 3'b000};
      n.at   = d_q.at + 6'(by_q);
      n.left = d_q.left > by_q ? d_q.left - by_q : 7'd0;
      for (int k = 0; k < KEY_LEN; k++) if (take_q[k]) n.key[k] = d_q.head[{1'b0, from_q[k]}];
      n.key[KEY_FLAGS]  = d_q.key[KEY_FLAGS] | flags_q[7:0];
      n.key[KEY_FLAGS2] = d_q.key[KEY_FLAGS2] | flags_q[15:8];
      n.key[KEY_VPORT]  = '0;
      n.key[KEY_CHAIN]  = '0;
      n.key[KEY_CT]     = '0;
    end

    always_ff @(posedge clk) at[s+1] <= n;
  end

  always_comb begin
    key                    = at[PARSE_STEPS].key;
    key[8*KEY_VPORT+:8]    = 8'(vport);
  end
  assign tcp_ctl = at[PARSE_STEPS].slow;
  assign prog    = at[PARSE_STEPS].prog;
  assign layers  = at[PARSE_STEPS].layers;

  if (KEY_LEN != 32 && KEY_LEN != 64 && KEY_LEN != 128) begin : g_check_key
    $error("KEY_BYTES is %0d, not 32, 64 or 128", KEY_LEN);
  end
  if (1 << ROW_W != PARSE_ROWS || PARSE_ROWS < 16) begin : g_check
    $error("PARSE_ROWS is %0d, not a power of two from 16", PARSE_ROWS);
  end

  logic unused;
  assign unused = ^at[PARSE_STEPS];

endmodule

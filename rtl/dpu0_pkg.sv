package dpu0_pkg;

  // The chip's size, from [chip.params] of ohm.toml or a configuration's:
  // each a power of two.
  localparam int QSIZE   = dpu0_params_pkg::QSIZE;
  localparam int ENTRIES = dpu0_params_pkg::ENTRIES;
  localparam int CONNS   = dpu0_params_pkg::CONNS;
  localparam int QDEPTH  = dpu0_params_pkg::QDEPTH;
  localparam int SLOTS   = dpu0_params_pkg::SLOTS;
  localparam int BANKS   = dpu0_params_pkg::BANKS;
  localparam int CHAINS    = dpu0_params_pkg::CHAINS;
  localparam int READS     = dpu0_params_pkg::READS;
  localparam int TX_BEATS  = dpu0_params_pkg::TX_BEATS;
  localparam int RX_FRAMES = dpu0_params_pkg::RX_FRAMES;
  localparam int PARSE_ROWS  = dpu0_params_pkg::PARSE_ROWS;
  localparam int PARSE_STEPS = dpu0_params_pkg::PARSE_STEPS;
  localparam int EDITS       = dpu0_params_pkg::EDITS;
  localparam int PARK        = dpu0_params_pkg::PARK;

  localparam logic [63:0] FEATURES = virtio_pkg::F_PLATFORM;

  // A frame's key, as dpu0_parser parses it from its first beat with the
  // program it has from reset, byte k of the key in bits 8k + 7:8k. Another
  // program has bytes of its own but for 0, 17 and 18, and KEY_L4, without
  // which a frame has no connection:
  //   0      ingress vport
  //   1      KEY_IPV4 | KEY_L4 | KEY_FRAG | KEY_FIRST_FRAG | KEY_ARP
  //   2-7    destination MAC        8-13   source MAC
  //   14-15  EtherType              16     IPv4 protocol
  //   17     chain                  18     state
  //   19     more flags, a program's own
  //   20-23  IPv4 source            24-27  IPv4 destination
  //   28-29  TCP or UDP source port 30-31  TCP or UDP destination port
  // in the frame's byte order, and zero where the frame has no such field:
  // IPv4's without an IPv4 header, the ports' without KEY_L4, which an
  // IPv4 header without options gives to a TCP or UDP datagram's first
  // fragment. KEY_FRAG marks any IPv4 fragment and KEY_FIRST_FRAG the
  // first, as tc flower's ip_flags frag and firstfrag do. KEY_ARP marks
  // ARP for IPv4 over Ethernet, whose opcode's low byte and sender's and
  // target's IPv4 addresses are where IPv4's protocol and addresses are, as
  // tc flower's arp_op, arp_sip and arp_tip are OVS's. The chain and state
  // are those of the lookup (dpu0_classify): zero in the first, and in one
  // after the exact table's (dpu0_exact), the rule's chain and the state that
  // the entry gives, which for a connection the driver has as CT_TRK, CT_EST,
  // and CT_RPL if the frame is its reply's, as tc flower's ct_state does.
  //
  // It is KEY_BYTES long: past byte 31, a program's own, and zero from reset.
  localparam int KEY_LEN = dpu0_params_pkg::KEY_BYTES;
  localparam int KEY_W   = 8 * KEY_LEN;
  localparam int KEY_AW  = $clog2(KEY_LEN);  // a byte of it

  localparam int KEY_VPORT = 0, KEY_FLAGS = 1, KEY_DST_MAC = 2, KEY_SRC_MAC = 8,
                 KEY_ETHERTYPE = 14, KEY_IP_PROTO = 16, KEY_CHAIN = 17, KEY_CT = 18,
                 KEY_FLAGS2 = 19,
                 KEY_IP_SRC = 20, KEY_IP_DST = 24, KEY_SRC_PORT = 28, KEY_DST_PORT = 30;

  localparam logic [7:0] KEY_IPV4 = 8'h01;
  localparam logic [7:0] KEY_L4   = 8'h02;
  localparam logic [7:0] KEY_FRAG = 8'h04;
  localparam logic [7:0] KEY_FIRST_FRAG = 8'h08;
  localparam logic [7:0] KEY_ARP  = 8'h10;

  // The packet buffer: SLOTS slots of SLOT_BEATS beats, a frame to a slot,
  // in BANKS banks, which each take a beat and give one a cycle. A slot's
  // beats are in one bank after another, so that frames under way at once
  // seldom want the same.
  localparam int BEAT       = 64;
  localparam int SLOT_BEATS = 32;
  localparam int SLOT_W     = $clog2(SLOTS);
  localparam int BEAT_W     = $clog2(SLOT_BEATS);
  localparam int BUF_W      = SLOT_W + BEAT_W;
  localparam int LEN_W      = $clog2(BEAT * SLOT_BEATS) + 1;

  // Each vport's queue and the CPU port's hold QDEPTH frames, beyond which a
  // frame for it is dropped. The queues, the ingresses, the egresses, the
  // classifier's stages and the frames parked take fewer than SLOTS: a frame always has a slot.

  // The cycles each of the parser's steps takes (dpu0_parser).
  localparam int PARSE_CYCLES = 5;

  // And the editor (dpu0_edit).
  localparam int EDIT_STAGES = 10;

  // The most slots an ingress has at once (dpu0_ingress), and the
  // classifier's stages (dpu0_classify), a frame to each.
  localparam int INGRESS_SLOTS = 4;
  localparam int CLASS_STAGES = 12 + PARSE_CYCLES * PARSE_STEPS + EDIT_STAGES;

  // A frame in the packet buffer: its slot and bytes, and the vport it came
  // in on or, a packet-out, is to go out of.
  typedef struct packed {
    logic [SLOT_W-1:0] slot;
    logic [LEN_W-1:0]  len;
    logic [2:0]        vport;
  } desc_t;

  localparam int IDX_W   = $clog2(ENTRIES);

  // Where a frame's headers start in its first beat, those that the parser's
  // rows mark: layer 0 is always the frame's start.
  localparam int LAYERS = 4;

  typedef struct packed {
    logic       valid;
    logic [5:0] at;
  } layer_t;

  typedef layer_t [LAYERS-1:0] layers_t;

  // An edit (dpu0_edit): writes, each of `len` bytes from byte `dst` of the
  // header that is layer `layer`, which it does without if a frame has none.
  // They are the edit's data from byte `src`, or, with copy, the frame's as it
  // came, from byte `src` of layer `from`; and with add, they are added, each
  // to the byte there. With sum, that layer's IPv4 checksum is made up for
  // the writes to it, which starts at an even byte.
  localparam int EDIT_W   = $clog2(EDITS);
  localparam int EDIT_OPS = 4;
  localparam int EDIT_LEN = 24;

  typedef struct packed {
    logic       valid;
    logic       copy;
    logic       add;
    logic [1:0] layer;
    logic [5:0] dst;
    logic [5:0] len;
    logic [1:0] from;
    logic [5:0] src;
  } write_op_t;

  typedef struct packed {
    logic                      sum;
    logic [1:0]                sum_layer;
    write_op_t [EDIT_OPS-1:0]  ops;
    logic [EDIT_LEN-1:0][7:0]  data;
  } edit_t;

  // The exact table (dpu0_exact): the entries it holds, EXACT_WAYS to a set,
  // and what is looked up in it: the number of a table in it, a connection's
  // the zone, and a value, bytes of a frame's key that a keyset picks.
  localparam int EXACT_WAYS = 4;
  localparam int EXACT_LEN  = dpu0_params_pkg::EXACT_BYTES;
  localparam int CONN_W     = $clog2(CONNS);

  typedef struct packed {
    logic [15:0]               number;
    logic [EXACT_LEN-1:0][7:0] value;
  } exact_t;

  // An entry's result: to forward to vports `data`, or none, to drop; or, with
  // on, to look the frame up again in its rule's chain with `data` its state.
  // One forwarded is edited by `edit`, unless that is 0.
  typedef struct packed {
    logic              on;
    logic [7:0]        data;
    logic [EDIT_W-1:0] edit;
  } result_t;

  // The exact table in memory (dpu0_flows), if it is there: up to
  // 1 << FLOW_SET_W sets of FLOW_WAYS entries of FLOW_LEN bytes, and where an
  // entry is in it; the PARK frames that may wait for theirs; and the GUARDS
  // parts of the matches, by whose they keep their order.
  localparam int FLOW_SET_W = 22;
  localparam int FLOW_WAYS  = 4;
  localparam int FLOW_WAY_W = $clog2(FLOW_WAYS);
  localparam int FLOW_LEN   = 64;
  localparam int PARK_W     = $clog2(PARK);
  localparam int GUARDS     = 64;
  localparam int GUARD_W    = $clog2(GUARDS);

  typedef struct packed {
    logic [FLOW_SET_W-1:0] set;
    logic [FLOW_WAY_W-1:0] way;
  } home_t;

  // What a frame parked waited for: its entry, with its counts, or that there
  // is none, unless it could not be read or is of another match by now.
  typedef struct packed {
    logic        found;
    logic        unsure;
    result_t     result;
    home_t       home;
    logic [63:0] packets;
    logic [63:0] bytes;
  } answer_t;

  // What the classifier tells dpu0_flows, and is told, as its ports have it.
  typedef struct packed {
    logic               set;
    logic [63:0]        base;
    logic [4:0]         log2;
    logic               keep;
    logic [SLOT_W-1:0]  keep_slot;
    exact_t             keep_match;
    logic [PARK_W-1:0]  ask_park;
    logic [GUARD_W-1:0] guard;
    logic               park;
    logic               park_need;
    desc_t              park_desc;
    logic [GUARD_W-1:0] park_guard;
    logic [511:0]       park_head;
    logic               done;
    logic [PARK_W-1:0]  done_park;
    logic               gone;
    logic [PARK_W-1:0]  gone_park;
    logic               evict;
    home_t              evict_home;
    logic [GUARD_W-1:0] evict_guard;
    logic               counts_valid;
    logic [63:0]        packets;
    logic [63:0]        bytes;
    logic               wait_;
    logic               wait_all;
    logic               hold;
    logic               settle;
  } flows_in_t;

  typedef struct packed {
    logic    on;
    logic    guarded;
    logic    full;
    answer_t answer;
    logic    waited;
    logic    written;
  } flows_out_t;

  // A keyset (dpu0_keysets): for each byte of a value, the key's that it is,
  // and the bits of that it has, the rest zero. There are KEYSETS, of which KEYSET_CT is a connection's.
  localparam int KEYSETS  = 4;
  localparam int KEYSET_W = $clog2(KEYSETS);
  localparam logic [KEYSET_W-1:0] KEYSET_CT = '0;

  typedef struct packed {
    logic [7:0]        mask;
    logic [KEY_AW-1:0] from;
  } pick_t;

  typedef pick_t [EXACT_LEN-1:0] keyset_t;

  // A rule's action: with exact, to look the frame up in the exact table, in
  // table `number` of it by keyset `keyset`, and by the result there, or
  // without one with state zero, up again in chain `chain`. With ct too, it is
  // for its connection, and goes to the CPU port without one. Else the action
  // is to forward to vports, bit v vport v's, or none, to drop, edited as an
  // entry's is.
  typedef struct packed {
    logic                exact;
    logic                ct;
    logic [KEYSET_W-1:0] keyset;
    logic [7:0]          chain;
    logic [15:0]         number;
    logic [7:0]          vports;
    logic [EDIT_W-1:0]   edit;
  } action_t;

  // A row of the parser's program (dpu0_parser). It is taken in state
  // `state`, with `need` bytes of the frame left, by a header whose bytes
  // sel, chosen by the row before, are `value` where `mask` is set. It copies
  // fields to the key, each `len` bytes of the header from `src` to the
  // key's from `dst`, none if zero; sets the key's flags, bytes KEY_FLAGS and
  // KEY_FLAGS2; marks the frame, with slow, as one conntrack must see; and
  // has the header be layer `mark`, unless that is 0.
  // Then it is done, or goes `advance` bytes on, and with ihl four times the
  // low half of the header's first byte more, to state `next`, whose rows
  // match bytes `sel`.
  localparam int PARSE_WINDOW = 32;
  localparam int PARSE_FIELDS = 4;

  typedef logic [3:0][4:0] sel_t;

  // A field: the key's bytes from dst to before upto, each from the header's
  // byte `by` past its own number, modulo PARSE_WINDOW. No two of a row's are
  // to have a byte in common.
  typedef struct packed {
    logic [KEY_AW:0]   upto;
    logic [KEY_AW-1:0] dst;
    logic [4:0]        by;
  } field_t;

  function automatic field_t field(logic [4:0] src, logic [KEY_AW-1:0] dst, logic [5:0] len);
    return '{upto: (KEY_AW+1)'(dst) + (KEY_AW+1)'(len), dst: dst, by: src - dst[4:0]};
  endfunction

  typedef struct packed {
    logic                      valid;
    logic [3:0]                state;
    logic [3:0][7:0]           value;
    logic [3:0][7:0]           mask;
    logic [6:0]                need;
    logic                      done;
    logic                      slow;
    logic                      ihl;
    logic [1:0]                mark;
    logic [3:0]                next;
    logic [5:0]                advance;
    sel_t                      sel;
    logic [15:0]               flags;
    field_t [PARSE_FIELDS-1:0] fields;
  } row_t;

  // A command of the eSwitch manager's controlq (dpu0_ctrl), held until its
  // result, to entry `entry` of the flow table or, with exact, the exact
  // table or, with parser, of the parser's program or, with keyset too, of its
  // keysets, or with edit too, of the edits. OP_SET puts a rule, key, mask and
  // action, in its entry, or a match and its result where it has a place, and
  // clears its counters;
  // OP_DEL takes the entry's out; and OP_READ reads its counters. The
  // program's OP_SET and OP_DEL are of that not in use, and OP_COMMIT, with
  // its first header's sel, puts that in use. With flows, and exact, OP_SET
  // has the exact table be a cache of that in memory, at `base`; OP_DEL has
  // it let go of a match's entry; and OP_READ reads the counters of that.
  typedef enum logic [1:0] {OP_SET, OP_DEL, OP_READ, OP_COMMIT} op_t;

  typedef struct packed {
    logic             valid;
    logic             exact;
    logic             parser;
    logic             keyset;
    logic             edit;
    logic             flows;
    op_t              op;
    logic [15:0]      entry;
    logic [KEY_W-1:0] key;
    logic [KEY_W-1:0] mask;
    action_t          action;
    exact_t           match;
    result_t          result;
    keyset_t          picks;
    edit_t            edits;
    row_t             row;
    sel_t             sel;
    logic [63:0]      base;
    logic [4:0]       log2;
  } cmd_t;

  // Its result, for a cycle, done: whether it was carried out, as it is but
  // for a match with no place; the entry of a match set; and the
  // entry's counters, all ones for a match that is not cached.
  typedef struct packed {
    logic        done;
    logic        ok;
    logic [15:0] entry;
    logic [63:0] packets;
    logic [63:0] bytes;
  } cmd_result_t;

endpackage

// A router of IPv4, with its options: a neighbour by its address, or else a
// route by the longest prefix, is the next hop, whose MAC addresses a frame
// is given, and its TTL is less one. What it has none for, what is not IPv4,
// and what a filter takes, a TTL that runs out, go the slow path.
#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dst;
    bit<48> src;
    bit<16> type;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  tos;
    bit<16> len;
    bit<16> id;
    bit<3>  flags;
    bit<13> frag;
    bit<8>  ttl;
    bit<8>  proto;
    bit<16> csum;
    bit<32> src;
    bit<32> dst;
}

header ipv4_options_t {
    varbit<320> data;
}

struct headers {
    ethernet_t     eth;
    ipv4_t         ipv4;
    ipv4_options_t options;
}

struct metadata {}

parser Parse(packet_in p, out headers hdr, inout metadata meta,
             inout standard_metadata_t std) {
    state start {
        p.extract(hdr.eth);
        transition select(hdr.eth.type) {
            0x0800: ipv4;
            default: accept;
        }
    }
    state ipv4 {
        p.extract(hdr.ipv4);
        p.extract(hdr.options, ((bit<32>)hdr.ipv4.ihl - 5) * 32);
        transition accept;
    }
}

control NoCheck(inout headers hdr, inout metadata meta) {
    apply {}
}

control Pipe(inout headers hdr, inout metadata meta,
             inout standard_metadata_t std) {
    action drop() {
        mark_to_drop(std);
    }
    action to_slow_path() {
        exit;
    }
    action route_it() {}
    action next_hop(bit<9> port, bit<48> src, bit<48> dst) {
        std.egress_spec = port;
        hdr.eth.src = src;
        hdr.eth.dst = dst;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table filter {
        key = {
            hdr.ipv4.isValid(): ternary;
            hdr.ipv4.ttl: ternary;
            hdr.ipv4.src: ternary;
        }
        actions = { route_it; to_slow_path; drop; }
        default_action = route_it();
    }
    table neighbour {
        key = {
            hdr.ipv4.isValid(): exact;
            hdr.ipv4.dst: exact;
        }
        actions = { next_hop; drop; NoAction; }
        default_action = NoAction();
    }
    table route {
        key = {
            hdr.ipv4.isValid(): exact;
            hdr.ipv4.dst: lpm;
        }
        actions = { next_hop; drop; NoAction; }
        default_action = NoAction();
    }

    apply {
        switch (filter.apply().action_run) {
            route_it: {
                switch (neighbour.apply().action_run) {
                    NoAction: { route.apply(); }
                }
            }
        }
    }
}

control NoEgress(inout headers hdr, inout metadata meta,
                 inout standard_metadata_t std) {
    apply {}
}

control Check(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(hdr.ipv4.isValid(),
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.tos, hdr.ipv4.len,
              hdr.ipv4.id, hdr.ipv4.flags, hdr.ipv4.frag, hdr.ipv4.ttl,
              hdr.ipv4.proto, hdr.ipv4.src, hdr.ipv4.dst, hdr.options.data },
            hdr.ipv4.csum, HashAlgorithm.csum16);
    }
}

control Deparse(packet_out p, in headers hdr) {
    apply {
        p.emit(hdr);
    }
}

V1Switch(Parse(), NoCheck(), Pipe(), NoEgress(), Check(), Deparse()) main;

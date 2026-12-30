// UDP and TCP over IPv4, with its options, or IPv6, in a VLAN or not. Its
// tables are only for their keys so far: dpu0-p4c compiles the parser, and
// what of each header the tables match is what goes in a frame's key.
#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dst;
    bit<48> src;
    bit<16> type;
}

header vlan_t {
    bit<3>  pcp;
    bit<1>  dei;
    bit<12> vid;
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

header ports_t {
    bit<16> src;
    bit<16> dst;
}

struct headers {
    ethernet_t     eth;
    vlan_t         vlan;
    ipv4_t         ipv4;
    ipv4_options_t options;
    ports_t        ports;
}

struct metadata {}

parser Parse(packet_in p, out headers hdr, inout metadata meta,
             inout standard_metadata_t std) {
    state start {
        p.extract(hdr.eth);
        transition select(hdr.eth.type) {
            0x8100: vlan;
            0x0800: ipv4;
            default: accept;
        }
    }
    state vlan {
        p.extract(hdr.vlan);
        transition select(hdr.vlan.type) {
            0x0800: ipv4;
            default: accept;
        }
    }
    state ipv4 {
        p.extract(hdr.ipv4);
        p.extract(hdr.options, ((bit<32>)hdr.ipv4.ihl - 5) * 32);
        transition select(hdr.ipv4.frag, hdr.ipv4.proto) {
            (0, 6): ports;
            (0, 17): ports;
            default: accept;
        }
    }
    state ports {
        p.extract(hdr.ports);
        transition accept;
    }
}

control NoCheck(inout headers hdr, inout metadata meta) {
    apply {}
}

control Pipe(inout headers hdr, inout metadata meta,
                inout standard_metadata_t std) {
    action forward(bit<9> port) {
        std.egress_spec = port;
    }
    action drop() {
        mark_to_drop(std);
    }
    table acl {
        key = {
            std.ingress_port: ternary;
            hdr.vlan.isValid(): ternary;
            hdr.vlan.vid: ternary;
            hdr.ipv4.isValid(): ternary;
            hdr.ipv4.proto: ternary;
            hdr.ipv4.dst: ternary;
            hdr.ports.isValid(): ternary;
            hdr.ports.dst: ternary;
        }
        actions = { forward; drop; }
        default_action = drop();
    }
    apply {
        acl.apply();
    }
}

control NoEgress(inout headers hdr, inout metadata meta,
               inout standard_metadata_t std) {
    apply {}
}

control Deparse(packet_out p, in headers hdr) {
    apply {
        p.emit(hdr);
    }
}

V1Switch(Parse(), NoCheck(), Pipe(), NoEgress(), NoCheck(), Deparse()) main;

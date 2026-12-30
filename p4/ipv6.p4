// UDP and TCP over IPv6, by its addresses, which take a key of 64 bytes.
// Without extension headers: a frame that has any has no ports.
#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dst;
    bit<48> src;
    bit<16> type;
}

header ipv6_t {
    bit<4>   version;
    bit<8>   class;
    bit<20>  flow;
    bit<16>  len;
    bit<8>   next;
    bit<8>   hops;
    bit<128> src;
    bit<128> dst;
}

header ports_t {
    bit<16> src;
    bit<16> dst;
}

struct headers {
    ethernet_t eth;
    ipv6_t     ipv6;
    ports_t    ports;
}

struct metadata {}

parser Parse(packet_in p, out headers hdr, inout metadata meta,
             inout standard_metadata_t std) {
    state start {
        p.extract(hdr.eth);
        transition select(hdr.eth.type) {
            0x86dd: ipv6;
            default: accept;
        }
    }
    state ipv6 {
        p.extract(hdr.ipv6);
        transition select(hdr.ipv6.next) {
            6: ports;
            17: ports;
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
            hdr.ipv6.isValid(): ternary;
            hdr.ipv6.next: ternary;
            hdr.ipv6.src: ternary;
            hdr.ipv6.dst: ternary;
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

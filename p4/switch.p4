// A switch of VLANs with an access list: the list drops, forwards to a port,
// or lets a frame on to the table of MAC addresses, by exact match, and one
// that is not there takes the slow path.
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

struct headers {
    ethernet_t eth;
    vlan_t     vlan;
    ipv4_t     ipv4;
}

struct metadata {
    bit<8> group;
}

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
    action allow() {}
    action to_group(bit<8> group) {
        meta.group = group;
    }

    table acl {
        key = {
            std.ingress_port: ternary;
            hdr.ipv4.isValid(): ternary;
            hdr.ipv4.src: ternary;
            hdr.ipv4.dst: lpm;
        }
        actions = { forward; drop; allow; }
        default_action = allow();
    }
    table mac {
        key = {
            hdr.vlan.vid: exact;
            hdr.eth.dst: exact;
        }
        actions = { forward; drop; to_group; }
        default_action = to_group(0);
    }
    table group {
        key = {
            meta.group: ternary;
            std.ingress_port: ternary;
        }
        actions = { forward; drop; NoAction; }
        default_action = NoAction();
    }

    apply {
        switch (acl.apply().action_run) {
            allow: {
                switch (mac.apply().action_run) {
                    to_group: { group.apply(); }
                }
            }
        }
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

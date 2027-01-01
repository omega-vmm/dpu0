#!/usr/bin/env python3
"""dpu0-p4c's tests: python3 p4/test_p4c.py. They take p4c, as it does.

A program compiled must give a frame the key that its P4 does, and have it go
where that does. Random frames go through both, and through tables of random
entries: the P4 by p4c's JSON, a header, a select and a table at a time, and
the chip's as model/switch/parser.rs and model/switch/switch.rs take them. The
chip's own tests load what is compiled here (tests/flow.rs), so that what these
take the chip to do is what it does."""

import importlib.machinery
import importlib.util
import random
import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dpu0_tables

loader = importlib.machinery.SourceFileLoader("p4c", str(HERE / "dpu0-p4c"))
p4c = importlib.util.module_from_spec(importlib.util.spec_from_loader("p4c", loader))
loader.exec_module(p4c)

FRAMES = 20000


def chip(program, frame, steps, key_bytes):
    """The key of `frame`, by the rows, and where its layers start."""
    key, state, sel = bytearray(key_bytes), 0, program.sel
    layers, start = {0: 0}, 0
    head = frame[:64].ljust(64, b"\0")
    left = min(len(frame), 64)
    for _ in range(steps):
        at = [head[s] for s in sel]
        for r in program.rows:
            if r.state == state and left >= r.need and all(
                (a ^ v) & m == 0 for a, v, m in zip(at, r.value, r.mask)
            ):
                break
        else:
            break
        for src, dst, n in r.fields:
            assert src + n <= p4c.WINDOW
            key[dst : dst + n] = head[src : src + n]
        if r.mark:
            layers[r.mark] = start
        key[1] |= r.key_flags[0]
        key[19] |= r.key_flags[1]
        if r.flags & p4c.ROW_DONE:
            break
        by = r.advance + (4 * (head[0] & 15) if r.flags & p4c.ROW_IHL else 0)
        start += by
        head, left = head[by:].ljust(64, b"\0"), max(left - by, 0)
        state, sel = r.next, r.sel
    return bytes(key), layers


# Among where a frame's headers start, its varbit's length.
OPTIONS_LEN = "$options$"


def csum16(data):
    total = sum(data[i] << 8 | data[i + 1] for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def edited(frame, layers, edit):
    """`frame` once model/switch/edit.rs has done `edit`, by its command."""
    was = frame[:64].ljust(64, b"\0")
    out, data, words = bytearray(was), edit[20:], set()
    for how, dst, n, src in [edit[i : i + 4] for i in range(4, 20, 4)]:
        layer, by = how >> 4 & 3, how >> 6
        if not n or layer not in layers or how & 1 and by not in layers:
            continue
        for i in range(n):
            at = layers[layer] + dst + i
            v = was[(layers[by] + src + i) % 64] if how & 1 else data[src + i]
            if at < 64:
                out[at] = (was[at] + v) & 0xFF if how & 2 else v
                if edit[0] and edit[1] == layer:
                    words.add(at // 2 * 2)
    if edit[0] and edit[1] in layers:
        at = layers[edit[1]] + 10
        both = bytes(b ^ 0xFF for b in was[at : at + 2])
        both += b"".join(out[w : w + 2] + bytes(b ^ 0xFF for b in was[w : w + 2]) for w in sorted(words))
        out[at : at + 2] = csum16(both).to_bytes(2, "big")
    return (bytes(out) + frame[64:])[: len(frame)]


class P4:
    """The parser of p4c's JSON, on frames cut to what the chip sees."""

    def __init__(self, bmv2):
        self.types = {t["name"]: t for t in bmv2["header_types"]}
        self.types = {h["name"]: self.types[h["header_type"]] for h in bmv2["headers"]}
        (parser,) = bmv2["parsers"]
        self.states = {s["name"]: s for s in parser["parse_states"]}
        self.first = parser["init_state"]
        # Those whose IPv4 checksum it updates: a frame's is right as it comes.
        self.sums = [c["target"] for c in bmv2["checksums"] if c.get("update")]

    def deparse(self, frame, fields, starts):
        """`frame` with `fields` in its headers, each where `starts` has it,
        and those checksums."""
        frame = bytearray(frame)
        for name, start in starts.items():
            if name == OPTIONS_LEN:
                continue
            lo = 8 * start
            for f, w, *_ in self.types[name]["fields"]:
                if w == "*":
                    continue
                shift = 8 * len(frame) - lo - w
                whole = int.from_bytes(frame, "big") & ~(((1 << w) - 1) << shift)
                frame[:] = (whole | fields[name, f] << shift).to_bytes(len(frame), "big")
                lo += w
        for name, _ in self.sums:
            if name in starts:
                at = starts[name]
                head = frame[at : at + 20 + starts.get(OPTIONS_LEN, 0)]
                head[10:12] = b"\0\0"
                frame[at + 10 : at + 12] = csum16(head).to_bytes(2, "big")
        return bytes(frame)

    def run(self, frame, rng, steer):
        """The frame, its fields, and where its headers start, their checksums
        right."""
        starts = {}
        frame, fields = self.parse(frame, rng, steer, starts)
        if self.sums:
            frame = self.deparse(frame, fields, starts)
            for name, f in self.sums:
                if name in starts:
                    at = starts[name] + 10
                    fields[name, f] = int.from_bytes(frame[at : at + 2], "big")
        return frame, fields, starts

    def parse(self, frame, rng, steer, starts):
        """The fields of the headers `frame` has. It is written to as it is
        parsed, for its selects to have what they look for: `steer` of them."""
        frame = bytearray(frame)
        end = 8 * min(len(frame), 64)
        fields, where, at = {}, {}, 0

        def bits(lo, n):
            whole = int.from_bytes(frame, "big")
            return whole >> (8 * len(frame) - lo - n) & ((1 << n) - 1)

        def put(lo, n, value):
            shift = 8 * len(frame) - lo - n
            whole = int.from_bytes(frame, "big") & ~(((1 << n) - 1) << shift) | value << shift
            frame[:] = whole.to_bytes(len(frame), "big")

        state = self.first
        while state is not None:
            s = self.states[state]
            if p4c.fails(s):
                return bytes(frame), fields
            mine = []
            for op in s["parser_ops"]:
                args = op["parameters"]
                name = args[0]["value"]
                if op["op"] == "set":
                    fields[tuple(name)] = p4c.evaluate(args[1], lambda *f: fields[f])
                    continue
                widths = [f[1] for f in self.types[name]["fields"]]
                if op["op"] == "extract_VL":
                    size = p4c.evaluate(args[1], lambda *f: fields[f]) & 0xFFFFFFFF
                    if size % 8 or size > 8 * self.types[name]["max_length"]:
                        return bytes(frame), fields
                    widths = [size]
                if at + sum(widths) > end:
                    return bytes(frame), fields
                mine.append((name, at))
                if op["op"] == "extract":
                    if any(f[0] == "ihl" for f in self.types[name]["fields"]) and rng.random() < 0.7:
                        put(at + 4, 4, rng.randrange(5, 9))
                    # Before its fields are read, a case of the select.
                    keys = s["transition_key"]
                    if keys and rng.random() < steer and keys[0]["value"][0] == name:
                        t = rng.choice(s["transitions"])
                        if t["type"] == "hexstr":
                            value = int(t["value"], 16)
                            for k in reversed(keys):
                                lo, n = at, 0
                                for f, w, *_ in self.types[name]["fields"]:
                                    if f == k["value"][1]:
                                        n = w
                                        break
                                    lo += w
                                put(lo, n, value & ((1 << n) - 1))
                                value >>= (n + 7) // 8 * 8
                    lo = at
                    for f, w, *_ in self.types[name]["fields"]:
                        fields[name, f] = bits(lo, w)
                        lo += w
                fields[name, p4c.VALID] = 1
                if op["op"] == "extract":
                    starts[name] = at // 8
                else:
                    starts[OPTIONS_LEN] = widths[0] // 8
                at += sum(widths)
            by = 0
            for k in s["transition_key"]:
                n = next(f[1] for f in self.types[k["value"][0]]["fields"] if f[0] == k["value"][1])
                by = by << (n + 7) // 8 * 8 | fields[tuple(k["value"])]
            for t in s["transitions"]:
                mask = int(t["mask"], 16) if t["mask"] else -1
                if t["type"] == "default" or by & mask == int(t["value"], 16) & mask:
                    state = t["next_state"]
                    break
            else:
                state = None
        return bytes(frame), fields


CPU = "cpu"
UNDEFINED = "undefined"


def ports(vports):
    return tuple(v for v in range(16) if vports >> v & 1)


def lookups(key, rules, keysets, exact):
    """Where the chip sends a frame of `key`, and its edit: `rules` are the flow table's,
    first to last, each a head, {byte: (value, mask)} and an edit, and `exact` a dict
    by a table's number and a value's bytes."""

    def ternary(key):
        for head, match, edit in rules:
            if all((key[b] ^ v) & m == 0 for b, (v, m) in match.items()):
                return head, edit
        return None, None

    key = bytearray(key)
    none = dpu0_tables.NO_EDIT
    head, edit = ternary(key)
    if head is None:
        return CPU, none
    if head[0] & 15 != dpu0_tables.EXACT:
        return ports(head[2] | head[3] << 8), edit
    value = bytes(key[b] & m for b, m in keysets[head[0] >> 4] or [])
    found = exact.get((head[2] | head[3] << 8, value))
    if found and found[0][0] != dpu0_tables.NEXT:
        return ports(found[0][1]), found[1]
    key[dpu0_tables.KEY_CHAIN] = head[1]
    key[dpu0_tables.KEY_STATE] = found[0][1] if found else 0
    head, edit = ternary(key)
    if head is None or head[0] & 15 == dpu0_tables.EXACT:
        return CPU, none
    return ports(head[2] | head[3] << 8), edit


class Ingress:
    """The ingress of p4c's JSON, and entries of its tables: each a match by
    field, an action, its parameters and a priority."""

    def __init__(self, bmv2):
        (pipe,) = [p for p in bmv2["pipelines"] if p["name"] == "ingress"]
        self.first = pipe["init_table"]
        self.tables = {t["name"]: t for t in pipe["tables"]}
        self.actions = {a["id"]: a for a in bmv2["actions"]}
        self.widths = {
            (h["name"], f[0]): f[1]
            for h in bmv2["headers"]
            for t in bmv2["header_types"] if t["name"] == h["header_type"]
            for f in t["fields"]
        }
        self.entries = {name: [] for name in self.tables}

    def width(self, target):
        if target[1] == p4c.VALID:
            return 1
        return 8 if target[1] == "ingress_port" else self.widths[tuple(target)]

    def run(self, fields):
        """Where a frame of `fields` goes, and what they are then."""
        fields, name, to = dict(fields), self.first, CPU
        while name is not None:
            t = self.tables[name]
            at = [fields.get(tuple(k["target"]), 0) for k in t["key"]]
            hits = [
                e for e in self.entries[name]
                if all((a ^ v) & m == 0 for a, (v, m) in zip(at, e["match"]))
            ]
            if hits:
                e = max(hits, key=lambda e: e["priority"])
                action, data = e["action"], e["data"]
            else:
                d = t["default_entry"]
                action, data = self.actions[d["action_id"]], [int(v, 16) for v in d["action_data"]]
            for p in action["primitives"]:
                args = p["parameters"]
                if p["op"] == "exit":
                    return to, fields
                if p["op"] == "mark_to_drop":
                    to = ()
                    continue
                v = args[1]
                if v["type"] == "runtime_data":
                    v = data[v["value"]]
                else:
                    if any(f not in fields for f in dpu0_tables.fields_of(v)):
                        fields[UNDEFINED] = True  # of a header not there
                    v = p4c.evaluate(v, lambda *f: fields.get(f, 0))
                if args[0]["value"][1] == "egress_spec":
                    to = (v,)
                else:
                    fields[tuple(args[0]["value"])] = v
            by = t["next_tables"]
            name = by["__HIT__" if hits else "__MISS__"] if "__HIT__" in by else by[action["name"]]
        return to, fields


HEADERS = """
#include <core.p4>
#include <v1model.p4>
header eth_t { bit<48> dst; bit<48> src; bit<16> type; }
header ipv4_t { bit<4> version; bit<4> ihl; bit<8> tos; bit<16> len; bit<16> id; bit<3> flags;
    bit<13> frag; bit<8> ttl; bit<8> proto; bit<16> csum; bit<32> src; bit<32> dst; }
header options_t { varbit<320> data; }
header bits_t { bit<3> a; bit<7> b; bit<6> c; bit<9> d; bit<7> e; }
header many_t { bit<8> a; bit<8> x0; bit<8> b; bit<8> x1; bit<8> c; bit<8> x2; bit<8> d;
    bit<8> x3; bit<8> e; bit<8> x4; bit<8> f; bit<8> n; }
header long_t { bit<256> a; bit<64> b; bit<8> n; bit<8> c; }
struct headers { eth_t eth; ipv4_t ipv4; options_t options; long_t long; bits_t bits; many_t many;
    bits_t last; many_t other; }
struct metadata {}
control None(inout headers hdr, inout metadata meta) { apply {} }
control Out(inout headers hdr, inout metadata meta, inout standard_metadata_t std) { apply {} }
"""


def source(states, keys):
    keys = "".join(f"{k}: ternary;" for k in keys)
    # Each header once, in the order that its states have them.
    emits = "".join(f"p.emit({h});" for h in dict.fromkeys(re.findall(r"extract\((hdr\.\w+)", states)))
    return HEADERS + f"""
control Deparse(packet_out p, in headers hdr) {{ apply {{ {emits} }} }}
parser Parse(packet_in p, out headers hdr, inout metadata meta, inout standard_metadata_t std) {{
{states}
}}
control Pipe(inout headers hdr, inout metadata meta, inout standard_metadata_t std) {{
    table t {{ key = {{ {keys} }} actions = {{ NoAction; }} }}
    apply {{ t.apply(); }}
}}
V1Switch(Parse(), None(), Pipe(), Out(), None(), Deparse()) main;
"""


OPTIONS = "p.extract(hdr.options, ((bit<32>)hdr.ipv4.ihl - 5) * 32);"
START = "state start { p.extract(hdr.eth); transition next; }"

# Each its states, and its keys.
GOOD = {
    "a mask, and no default": (
        """state start { p.extract(hdr.eth); transition select(hdr.eth.type) {
            0x0800 &&& 0xff00: ipv4; 0x1234: bits; } }
        state ipv4 { p.extract(hdr.ipv4); transition accept; }
        state bits { p.extract(hdr.bits); transition accept; }""",
        ["hdr.eth.type", "hdr.ipv4.isValid()", "hdr.ipv4.flags", "hdr.bits.b", "hdr.bits.d"],
    ),
    "a select by parts of bytes": (
        START + """state next { p.extract(hdr.bits); transition select(hdr.bits.b, hdr.bits.d) {
            (5, 0x101): many; (0x41, _): last; default: accept; } }
        state many { p.extract(hdr.many); transition accept; }
        state last { p.extract(hdr.last); transition accept; }""",
        ["hdr.bits.a", "hdr.bits.c", "hdr.many.b", "hdr.last.isValid()", "hdr.last.e"],
    ),
    "more fields than a row has": (
        START + """state next { p.extract(hdr.many); transition select(hdr.many.n) {
            1: bits; 2: other; default: accept; } }
        state bits { p.extract(hdr.bits); transition accept; }
        state other { p.extract(hdr.other); transition accept; }""",
        ["hdr.many.a", "hdr.many.b", "hdr.many.c", "hdr.many.d", "hdr.many.e", "hdr.many.f",
         "hdr.bits.d", "hdr.other.f"],
    ),
    "a header past the window, its select last": (
        """state start { p.extract(hdr.long); transition select(hdr.long.n) {
            7: bits; 8: last; default: accept; } }
        state bits { p.extract(hdr.bits); transition accept; }
        state last { p.extract(hdr.last); transition accept; }""",
        ["hdr.long.b", "hdr.long.c", "hdr.long.isValid()", "hdr.bits.a", "hdr.last.isValid()"],
    ),
    "a select by what no table asks for": (
        """state start { p.extract(hdr.long); transition select(hdr.long.n) {
            7: bits; default: accept; } }
        state bits { p.extract(hdr.bits); transition accept; }""",
        ["hdr.long.isValid()", "hdr.bits.a"],
    ),
    "two headers in a state": (
        """state start { p.extract(hdr.eth); p.extract(hdr.bits);
            transition select(hdr.eth.type) { 0x0800: many; default: accept; } }
        state many { p.extract(hdr.many); transition accept; }""",
        ["hdr.eth.src", "hdr.bits.isValid()", "hdr.bits.e", "hdr.many.a"],
    ),
    "options, then a header, or its end": (
        """state start { p.extract(hdr.ipv4); """ + OPTIONS + """
            transition select(hdr.ipv4.proto) { 17: bits; default: accept; } }
        state bits { p.extract(hdr.bits); transition accept; }""",
        ["hdr.ipv4.isValid()", "hdr.ipv4.tos", "hdr.ipv4.src", "hdr.bits.isValid()", "hdr.bits.a"],
    ),
    "options after more fields than a row has": (
        """state start { p.extract(hdr.ipv4); """ + OPTIONS + """
            transition select(hdr.ipv4.proto) { 17: bits; default: accept; } }
        state bits { p.extract(hdr.bits); transition accept; }""",
        ["hdr.ipv4.version", "hdr.ipv4.len", "hdr.ipv4.flags", "hdr.ipv4.ttl", "hdr.ipv4.src",
         "hdr.bits.a"],
    ),
    "states that no table asks for": (
        START + """state next { p.extract(hdr.bits); transition select(hdr.bits.d) {
            1: many; default: accept; } }
        state many { p.extract(hdr.many); transition other; }
        state other { p.extract(hdr.other); transition accept; }""",
        ["hdr.eth.dst"],
    ),
}

BAD = {
    "in a loop": (
        "state start { p.extract(hdr.eth); transition select(hdr.eth.type) { 1: start; default: accept; } }",
        ["hdr.eth.type"],
    ),
    "steps, past": (
        """state start { p.extract(hdr.bits); transition a; }
        state a { p.extract(hdr.last); transition b; } state b { p.extract(hdr.many); transition c; }
        state c { p.extract(hdr.other); transition d; } state d { p.extract(hdr.eth); transition accept; }""",
        ["hdr.eth.type"],
    ),
    "past 4": (
        """state start { p.extract(hdr.eth); transition select(hdr.eth.dst) {
            1: next; default: accept; } }
        state next { p.extract(hdr.bits); transition accept; }""",
        ["hdr.bits.a"],
    ),
    "more than a key of 32": (
        "state start { p.extract(hdr.long); transition accept; }", ["hdr.long.a"],
    ),
    "another state's": (
        """state start { p.extract(hdr.eth); transition select(hdr.eth.type) {
            1: next; default: accept; } }
        state next { p.extract(hdr.bits); transition select(hdr.eth.src) {
            1: many; default: accept; } }
        state many { p.extract(hdr.many); transition accept; }""",
        ["hdr.many.a"],
    ),
    "which is no header's": (START.replace("next", "accept"), ["std.packet_length"]),
    "a varbit's length other": (
        "state start { p.extract(hdr.ipv4); p.extract(hdr.options, (bit<32>)hdr.ipv4.ihl * 8);"
        "transition accept; }",
        ["hdr.ipv4.src"],
    ),
}


CHECKSUM = """control Sum(inout headers hdr, inout metadata meta) { apply {
    update_checksum(hdr.ipv4.isValid(), { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.tos, hdr.ipv4.len,
        hdr.ipv4.id, hdr.ipv4.flags, hdr.ipv4.frag, hdr.ipv4.ttl, hdr.ipv4.proto, hdr.ipv4.src,
        hdr.ipv4.dst }, hdr.ipv4.csum, HashAlgorithm.csum16); } }
"""


def switch(body, checksum=""):
    """A program of an Ethernet header, IPv4's and another, and the ingress
    `body`."""
    states = """state start { p.extract(hdr.eth); transition select(hdr.eth.type) {
        0x0800: ipv4; default: accept; } }
        state ipv4 { p.extract(hdr.ipv4); transition select(hdr.ipv4.proto) {
            17: many; default: accept; } }
        state many { p.extract(hdr.many); transition accept; }"""
    text = source(states, [])
    at = text.index("control Pipe")
    return text[:at].replace("struct metadata {}", "struct metadata { bit<6> tag; bit<16> wide; }") + checksum + f"""
control Pipe(inout headers hdr, inout metadata meta, inout standard_metadata_t std) {{
    action to(bit<9> port) {{ std.egress_spec = port; }}
    action to_exit(bit<9> port) {{ std.egress_spec = port; exit; }}
    action to_2() {{ std.egress_spec = 2; }}
    action drop() {{ mark_to_drop(std); }}
    action drop_exit() {{ mark_to_drop(std); exit; }}
    action on() {{}}
    action mark(bit<6> tag) {{ meta.tag = tag; }}
    action mark_9() {{ meta.tag = 9; }}
    action widen(bit<16> w) {{ meta.wide = w; }}
    action rewrite(bit<48> a) {{ hdr.eth.dst = a; }}
    {body}
}}
V1Switch(Parse(), None(), Pipe(), Out(), {"Sum" if checksum else "None"}(), Deparse()) main;
"""


IN = "std.ingress_port"
ACL = "table acl { key = { std.ingress_port: ternary; hdr.ipv4.dst: ternary; }"
MAC = "table mac { key = { hdr.eth.dst: exact; std.ingress_port: exact; }"
LAST = "table last { key = { meta.tag: ternary; std.ingress_port: ternary; }"

# Each an ingress, and places that enough of its frames must go.
TABLES = {
    "one ternary": (
        ACL + "actions = { to; drop; on; to_2; } default_action = to_2(); } apply { acl.apply(); }",
        [(2,), (), CPU],
    ),
    "one of prefixes, the longest first": (
        "table route { key = { hdr.ipv4.dst: lpm; } actions = { to; drop; } "
        "default_action = drop(); } apply { route.apply(); }",
        [(), (0,), (1,)],
    ),
    "one exact, its default a drop": (
        MAC + "actions = { to; drop; on; } default_action = drop(); } apply { mac.apply(); }",
        [(), (1,), CPU],
    ),
    "one exact, its default nothing": (
        MAC + "actions = { to; drop; } } apply { mac.apply(); }", [(), (1,), CPU],
    ),
    "a ternary, and an exact by its hit": (
        ACL + "actions = { on; drop_exit; } default_action = drop_exit(); }"
        + MAC + "actions = { to; on; to_2; } default_action = to_2(); }"
        + "apply { if (acl.apply().hit) { mac.apply(); } }",
        [(), (2,), CPU],
    ),
    "all three, a tag between, and an exit": (
        ACL + "actions = { on; to_exit; drop; } default_action = on(); }"
        + MAC + "actions = { mark; mark_9; to; } default_action = mark(0); }"
        + LAST + "actions = { to; drop; on; } default_action = to(3); }"
        + "apply { switch (acl.apply().action_run) { on: { switch (mac.apply().action_run) {"
          "to: {} default: { last.apply(); } } } } }",
        [(), (0,), (1,), (3,), CPU],
    ),
    "two ternary, no exact between": (
        ACL + "actions = { on; drop; to; } default_action = on(); }"
        + "table last { key = { hdr.eth.dst: ternary; } actions = { to; drop; } }"
        + "apply { switch (acl.apply().action_run) { on: { last.apply(); } } }",
        [(), (0,), CPU],
    ),
    "two exact": (
        MAC + "actions = { on; to; } default_action = on(); }"
        + "table last { key = { hdr.ipv4.src: exact; } actions = { to; drop; } default_action = drop(); }"
        + "apply { switch (mac.apply().action_run) { on: { last.apply(); } } }",
        [(), (0,), (1,)],
    ),
    "one of two exact, by the action of a ternary": (
        ACL + "actions = { on; mark_none; drop; } default_action = drop(); }"
        + MAC + "actions = { to; drop; } default_action = drop(); }"
        + "table other { key = { hdr.ipv4.src: exact; } actions = { to; on; } default_action = to(2); }"
        + "apply { switch (acl.apply().action_run) { on: { mac.apply(); }"
          "mark_none: { other.apply(); } } }",
        [(), (0,), (2,)],
    ),
}
TABLES = {k: (("action mark_none() {}" if "mark_none" in b else "") + b, s) for k, (b, s) in TABLES.items()}

# Each an action's parameters and assignments, and whether IPv4's checksum is
# updated.
REWRITES = {
    "a router's": (
        "bit<48> s, bit<48> d", "hdr.eth.src = s; hdr.eth.dst = d; hdr.ipv4.ttl = hdr.ipv4.ttl - 1;", True),
    "a checksum left": ("bit<32> d", "hdr.ipv4.dst = d; hdr.many.n = 7;", False),
    "a swap": (
        "", "bit<48> a = hdr.eth.src; hdr.eth.src = hdr.eth.dst; hdr.eth.dst = a;"
        "bit<32> b = hdr.ipv4.src; hdr.ipv4.src = hdr.ipv4.dst; hdr.ipv4.dst = b;", True),
    "one header's by another's": (
        "bit<8> t", "hdr.ipv4.tos = hdr.many.b; hdr.many.b = hdr.ipv4.ttl; hdr.ipv4.ttl = t; "
        "hdr.many.x1 = hdr.many.x1 + 200;", True),
    "one written twice": (
        "bit<32> a", "hdr.ipv4.src = a; hdr.ipv4.dst = hdr.ipv4.src; hdr.ipv4.src = 0x0a000001;", True),
    "one added to twice, of zero": (
        "bit<16> a", "hdr.ipv4.id = a; hdr.ipv4.len = 0; hdr.ipv4.tos = hdr.ipv4.tos + 0;", True),
}
BAD_REWRITES = {
    "is not whole bytes": ("", "hdr.ipv4.ihl = 5;", False),
    "more than a byte and a constant": ("", "hdr.ipv4.id = hdr.ipv4.id + 1;", False),
    "past an edit's": (
        "", "hdr.many.a = 1; hdr.many.b = 1; hdr.many.c = 1; hdr.many.d = 1; hdr.many.e = 1;", False),
    "a checksum that is updated": ("", "hdr.ipv4.csum = 1;", True),
    "does add_header": ("", "hdr.last.setValid();", False),
}


def rewrite(params, body, checksum):
    """A program whose action rw forwards, and does `body`."""
    return switch(
        f"action rw({params}) {{ std.egress_spec = 1; {body} }}" + MAC
        + "actions = { rw; to; drop; } default_action = " + ("rw();" if not params else "to(2);")
        + "} apply { mac.apply(); }", CHECKSUM if checksum else "")


BAD_TABLES = {
    "forwards or drops, and then": (
        ACL + "actions = { to; } }" + MAC + "actions = { to; } } apply { acl.apply(); mac.apply(); }"
    ),
    "fourth table": (
        ACL + "actions = { on; } }" + MAC + "actions = { on; } }"
        + LAST + "actions = { on; } } table four { key = { hdr.eth.src: exact; } actions = { to; } }"
        + "apply { acl.apply(); mac.apply(); last.apply(); four.apply(); }"
    ),
    "rewrites eth.dst and does not forward": ACL + "actions = { rewrite; } } apply { acl.apply(); }",
    "only a table in the exact table": (
        ACL + "actions = { mark; } }" + LAST + "actions = { to; } } apply { acl.apply(); last.apply(); }"
    ),
    "of 8 bits at most": MAC + "actions = { widen; } } apply { mac.apply(); }",
    "to other than 0": (
        MAC + "actions = { mark; } default_action = mark(1); }" + LAST
        + "actions = { to; } } apply { mac.apply(); last.apply(); }"
    ),
    "an if other than": ACL + "actions = { to; } } apply { if (hdr.ipv4.isValid()) { acl.apply(); } }",
    "a range match": "table r { key = { hdr.ipv4.ttl: range; } actions = { to; } } apply { r.apply(); }",
}


def frontend(text):
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        path = Path(d) / "t.p4"
        path.write_text(text)
        return p4c.frontend(path)


class Test(unittest.TestCase):
    def fill(self, ingress, tables, frames, rng):
        """Random entries, of values that `frames` have, for the P4 and as the
        chip has them."""
        rules, exact = [], {}
        for name, t in ingress.tables.items():
            ingress.entries[name] = []
            seen = set()
            most = 40 if all(k["match_type"] == "exact" for k in t["key"]) else 12
            for n in range(rng.choice([0, 3, most, most])):
                fields, match, given = rng.choice(frames), [], {}
                for k in t["key"]:
                    width = ingress.width(k["target"])
                    whole = (1 << width) - 1
                    v = fields.get(tuple(k["target"]), rng.getrandbits(min(width, 2)))
                    m = whole
                    if k["match_type"] == "lpm":
                        bits = rng.randrange(width + 1)
                        m = whole >> bits ^ whole
                    elif k["match_type"] == "ternary":
                        m = rng.choice([0, 0, whole, rng.getrandbits(width)])
                    match.append((v & m, m))
                    as_given = v if k["match_type"] == "exact" else (v, m)
                    given[k["name"].replace(p4c.VALID, "isValid()")] = (
                        (v, bits) if k["match_type"] == "lpm" else as_given
                    )
                if tuple(match) in seen:
                    continue
                seen.add(tuple(match))
                action = ingress.actions[rng.choice(t["action_ids"])]
                data = [rng.randrange(4) if p["bitwidth"] < 32 else rng.getrandbits(p["bitwidth"])
                        for p in action["runtime_data"]]
                kinds = {k["match_type"] for k in t["key"]}
                priority = 1 + n
                if kinds & {"lpm"} and "ternary" not in kinds:
                    priority = sum(bin(m).count("1") for (_, m), k in zip(match, t["key"])
                                   if k["match_type"] == "lpm")
                ingress.entries[name].append(
                    {"match": match, "action": action, "data": data, "priority": priority})
                kind, order, head, bits, edit = dpu0_tables.entry(
                    tables.info, name, given, action["name"], data, priority)
                if kind == "ternary":
                    rules.append((order, head, bits, edit))
                else:
                    value = bytes(bits[b][0] for b in range(len(bits)))
                    exact[head[2] | head[3] << 8, value] = head, edit
        rules.sort(key=lambda r: r[0])
        rules = [r[1:] for r in rules]
        rules += [(r["head"], {b: (v, 0xFF) for b, v in r["match"]}, r["edit"]) for r in tables.static]
        return rules, exact

    def goes_alike(self, bmv2, tables, frames, rng):
        """Each of `frames`, with its fields and key and where its headers and
        layers are, goes where its P4 has it, and as that has it."""
        ingress, p4, went = Ingress(bmv2), P4(bmv2), {}
        first = next(iter(frames[max(range(len(frames)), key=lambda i: len(frames[i][3]))][3]))
        for _ in range(100):
            # Few enough frames that many are an entry's own.
            some = rng.sample(frames, 25)
            rules, exact = self.fill(ingress, tables, [f[0] for f in some], rng)
            for fields, key, frame, starts, layers in some + rng.sample(frames, 25):
                want, now = ingress.run(fields)
                got, edit = lookups(key, rules, tables.keysets, exact)
                self.assertEqual(got, want, f"{fields}")
                went[want] = went.get(want, 0) + 1
                if want not in (CPU, ()) and first in starts and UNDEFINED not in now:
                    as_p4 = p4.deparse(frame, now, starts)
                    self.assertEqual(
                        edited(frame, layers, edit).hex(), as_p4.hex(), f"{frame.hex()} by {edit.hex()}")
                    went["edited"] = went.get("edited", 0) + (as_p4 != frame)
        return went

    def equal(self, bmv2, sizes, exact_bytes=16):
        program = p4c.Compiler(bmv2, *sizes).compile()
        tables = dpu0_tables.Tables(bmv2, program, exact_bytes)
        frames = []
        p4, rng = P4(bmv2), random.Random(1)
        seen = {}
        for _ in range(FRAMES):
            frame = rng.randbytes(rng.choice([rng.randrange(1, 80), 64, 64, 1514]))
            frame, fields, starts = p4.run(frame[:80], rng, 0.9)
            key, layers = chip(program, frame, sizes[2], sizes[0])
            key = bytearray(key)
            key[0] = rng.randrange(4)
            frames.append((fields | {("standard_metadata", "ingress_port"): key[0]}, bytes(key),
                           frame, starts, layers))
            for name, byte, bit, width in program.layout:
                if name == "standard_metadata.ingress_port":
                    continue
                header, _, field = name.partition(".")
                field = p4c.VALID if field == "isValid()" else field
                got = int.from_bytes(key[byte:], "big") >> 8 * (len(key) - byte) - bit - width
                want = fields.get((header, field), 0)
                self.assertEqual(got & (1 << width) - 1, want, f"{name} of {frame.hex()}")
                seen.setdefault(name, set()).add((header, p4c.VALID) in fields)
        for name, had in seen.items():
            self.assertIn(True, had, f"no frame had {name}")
        return program, tables, self.goes_alike(bmv2, tables, frames, rng)

    def test_the_programs_here(self):
        for path in sorted(HERE.glob("*.p4")):
            with self.subTest(path.name):
                bmv2 = p4c.frontend(path)
                program, tables, _ = self.equal(bmv2, *p4c.sizes("400g"))
                for file, data in p4c.files(program, tables, path.with_suffix(".p4b")).items():
                    self.assertEqual(file.read_bytes(), data, f"{file.name} is stale")

    def test_programs_of_every_kind(self):
        for name, (states, keys) in GOOD.items():
            with self.subTest(name):
                self.equal(frontend(source(states, keys)), (32, 32, 4), 32)

    def test_tables_of_every_kind(self):
        for name, (body, some) in TABLES.items():
            with self.subTest(name):
                _, _, went = self.equal(frontend(switch(body)), (64, 32, 4), 40)
                self.assertGreater(min(went.get(to, 0) for to in some), 50, f"{went}")

    def test_rewrites_of_every_kind(self):
        for name, (params, body, checksum) in REWRITES.items():
            with self.subTest(name):
                _, _, went = self.equal(
                    frontend(rewrite(params, body, checksum)), (64, 32, 4), 40)
                self.assertGreater(went["edited"], 50, f"{went}")

    def test_rewrites_the_chip_cannot_do_are_refused(self):
        for why, (params, body, checksum) in BAD_REWRITES.items():
            with self.subTest(why):
                bmv2 = frontend(rewrite(params, body, checksum))
                program = p4c.Compiler(bmv2, 64, 32, 4).compile()
                with self.assertRaisesRegex(p4c.Error, why):
                    dpu0_tables.Tables(bmv2, program, 40)

    def test_a_deparser_that_changes_a_frame_is_refused(self):
        states, keys = GOOD["two headers in a state"]
        text = source(states, keys)
        for find, put, why in [
            ("p.emit(hdr.bits);", "", "does not emit bits"),
            ("p.emit(hdr.eth);p.emit(hdr.bits);", "p.emit(hdr.bits);p.emit(hdr.eth);", "before eth"),
        ]:
            self.assertIn(find, text)
            with self.assertRaisesRegex(p4c.Error, why):
                p4c.Compiler(frontend(text.replace(find, put)), 32, 32, 4).compile()

    def test_tables_the_chip_cannot_have_are_refused(self):
        for why, body in BAD_TABLES.items():
            with self.subTest(why):
                bmv2 = frontend(switch(body))
                program = p4c.Compiler(bmv2, 64, 32, 4).compile()
                with self.assertRaisesRegex(p4c.Error, why):
                    dpu0_tables.Tables(bmv2, program, 40)

    def test_what_the_chip_cannot_do_is_refused(self):
        for why, (states, keys) in BAD.items():
            with self.subTest(why):
                bmv2 = frontend(source(states, keys))
                with self.assertRaisesRegex(p4c.Error, why):
                    p4c.Compiler(bmv2, 32, 32, 4).compile()


if __name__ == "__main__":
    unittest.main()

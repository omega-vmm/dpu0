#!/usr/bin/env python3
"""dpu0-p4c's tests: python3 p4/test_p4c.py. They take p4c, as it does.

A program compiled must give a frame the key that its P4 does. Random frames
go through both: the P4 by p4c's JSON, a header and a select at a time, and
the rows as rtl/dpu0_parser.sv takes them. The RTL's own tests load what is
compiled here (tests/flow.rs), so that the model is the chip's."""

import importlib.machinery
import importlib.util
import random
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
loader = importlib.machinery.SourceFileLoader("p4c", str(HERE / "dpu0-p4c"))
p4c = importlib.util.module_from_spec(importlib.util.spec_from_loader("p4c", loader))
loader.exec_module(p4c)

FRAMES = 20000


def chip(program, frame, steps, key_bytes):
    """The key of `frame`, by the rows."""
    key, state, sel = bytearray(key_bytes), 0, program.sel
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
        key[1] |= r.key_flags[0]
        key[19] |= r.key_flags[1]
        if r.flags & p4c.ROW_DONE:
            break
        by = r.advance + (4 * (head[0] & 15) if r.flags & p4c.ROW_IHL else 0)
        head, left = head[by:].ljust(64, b"\0"), max(left - by, 0)
        state, sel = r.next, r.sel
    return bytes(key)


class P4:
    """The parser of p4c's JSON, on frames cut to what the chip sees."""

    def __init__(self, bmv2):
        self.types = {t["name"]: t for t in bmv2["header_types"]}
        self.types = {h["name"]: self.types[h["header_type"]] for h in bmv2["headers"]}
        (parser,) = bmv2["parsers"]
        self.states = {s["name"]: s for s in parser["parse_states"]}
        self.first = parser["init_state"]

    def run(self, frame, rng, steer):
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
struct headers { eth_t eth; ipv4_t ipv4; options_t options; bits_t bits; many_t many; long_t long;
    bits_t last; many_t other; }
struct metadata {}
control None(inout headers hdr, inout metadata meta) { apply {} }
control Out(inout headers hdr, inout metadata meta, inout standard_metadata_t std) { apply {} }
control Deparse(packet_out p, in headers hdr) { apply {} }
"""


def source(states, keys):
    keys = "".join(f"{k}: ternary;" for k in keys)
    return HEADERS + f"""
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


def frontend(text):
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        path = Path(d) / "t.p4"
        path.write_text(text)
        return p4c.frontend(path)


class Test(unittest.TestCase):
    def equal(self, bmv2, sizes):
        program = p4c.Compiler(bmv2, *sizes).compile()
        p4, rng = P4(bmv2), random.Random(1)
        seen = {}
        for _ in range(FRAMES):
            frame = rng.randbytes(rng.choice([rng.randrange(1, 80), 64, 64, 1514]))
            frame, fields = p4.run(frame[:80], rng, 0.9)
            key = chip(program, frame, sizes[2], sizes[0])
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
        return program

    def test_the_programs_here(self):
        for path in sorted(HERE.glob("*.p4")):
            with self.subTest(path.name):
                bmv2 = p4c.frontend(path)
                program = self.equal(bmv2, p4c.sizes("400g"))
                built = path.with_suffix(".p4b")
                self.assertEqual(built.read_bytes(), p4c.image(program, path.stem), "stale")
                layout = "".join(" ".join(map(str, f)) + "\n" for f in program.layout)
                self.assertEqual(built.with_suffix(".key").read_text(), layout, "stale")

    def test_programs_of_every_kind(self):
        for name, (states, keys) in GOOD.items():
            with self.subTest(name):
                self.equal(frontend(source(states, keys)), (32, 32, 4))

    def test_what_the_chip_cannot_do_is_refused(self):
        for why, (states, keys) in BAD.items():
            with self.subTest(why):
                bmv2 = frontend(source(states, keys))
                with self.assertRaisesRegex(p4c.Error, why):
                    p4c.Compiler(bmv2, 32, 32, 4).compile()


if __name__ == "__main__":
    unittest.main()

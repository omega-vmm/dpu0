"""Static timing of a netlist Yosys mapped to a Liberty library: the longest
path to each register and RAM, by the library's NLDM tables, with the slew of
each net and the load of its pins. There is no placement yet, so a net's wire
is WIRE_FF for each pin it goes to, and its resistance is left out; and one of many
pins has the buffers layout would give it.

What it leaves out makes a design look faster than it is: wires' resistance,
the clock's skew, on-chip variation, and crosstalk. So its use is to find the
paths that cannot work, not to sign off those that do."""

import gzip
import json
import os
import pickle
import re

import numpy as np

WIRE_FF = 1.7  # 10 um of ASAP7's average signal layer, 0.166 fF/um
PORT_FF = 4.0
# A net of more pins than FAN goes to them through a tree of buffers, each
# driving FAN, as layout would build one, each level taking BUFFER_PS.
FAN, BUFFER_PS, BUFFER_FF = 16, 45.0, 1.2
IN_SLEW = 20.0
# A RAM's access and setup, ps: OpenROAD-flow-scripts' fakeram7_256x256, a
# macro of its ASAP7 platform, at the typical corner.
RAM_ACCESS, RAM_SETUP, RAM_SLEW, RAM_PIN_FF = 227.0, 13.0, 20.0, 2.0

ARCS = ("cell_rise", "cell_fall", "rise_transition", "fall_transition")
NUM = re.compile(r"[-+0-9.eE]+")


def groups(text):
    """Liberty as nested [name, argument, attributes, groups]."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S).replace("\\\n", "")
    root = ["", "", {}, []]
    stack = [root]
    token = re.compile(
        r'\s*(?:(\w+)\s*\(([^()]*)\)\s*(\{|;?)|(\w+)\s*:\s*("[^"]*"|[^;\n]*?)\s*(?:;|\n)|(\}))'
    )
    at = 0
    while m := token.match(text, at):
        at = m.end()
        name, arg, brace, attr, value, close = m.groups()
        if close:
            stack.pop()
        elif attr:
            stack[-1][2][attr] = value.strip('"')
        elif brace == "{":
            group = [name, arg.strip().strip('"'), {}, []]
            stack[-1][3].append(group)
            stack.append(group)
        else:
            stack[-1][2][name] = arg
    if text[at:].strip():
        raise ValueError(f"Liberty not understood at: {text[at:at + 80]!r}")
    return root[3][0]


def numbers(text):
    return [float(n) for n in NUM.findall(text)]


def read_library(paths, cache):
    """Each cell's area, pins' capacitances, arcs, and, of a flip-flop, setup."""
    if os.path.exists(cache) and all(os.path.getmtime(p) < os.path.getmtime(cache) for p in paths):
        with open(cache, "rb") as f:
            return pickle.load(f)
    cells = {}
    for path in paths:
        with (gzip.open if path.endswith(".gz") else open)(path, "rt") as f:
            library = groups(f.read())
        for kind, name, attrs, parts in library[3]:
            if kind != "cell":
                continue
            cell = {"area": float(attrs["area"]), "cap": {}, "out": set(), "arcs": {}, "setup": 0.0}
            for part, pin, pattrs, timings in parts:
                if part != "pin":
                    continue
                if pattrs["direction"] == "output":
                    cell["out"].add(pin)
                else:
                    cell["cap"][pin] = float(pattrs.get("capacitance", 0))
                for kind_, _, t, tables in timings:
                    if kind_ != "timing":
                        continue
                    what = t.get("timing_type", "combinational")
                    if what == "setup_rising":
                        # At the middle of the table: 20 ps slews and more.
                        for table in tables:
                            if table[0].endswith("_constraint"):
                                v = np.array(numbers(table[2]["values"])).reshape(7, 7)
                                cell["setup"] = max(cell["setup"], v[2, 2])
                    elif what in ("combinational", "rising_edge"):
                        found = {k: a for k, _, a, _ in tables if k in ARCS}
                        if len(found) != 4:
                            continue
                        axes = found["cell_rise"]
                        values = np.array([numbers(found[a]["values"]) for a in ARCS])
                        key = (t["related_pin"], pin, t.get("timing_sense", "non_unate"))
                        entry = (numbers(axes["index_1"]), numbers(axes["index_2"]),
                                 values.reshape(4, 7, 7))
                        # An arc's conditions, at their worst.
                        if key in cell["arcs"]:
                            np.maximum(cell["arcs"][key][2], entry[2], out=cell["arcs"][key][2])
                        else:
                            cell["arcs"][key] = entry
            cells[name] = cell
    with open(cache, "wb") as f:
        pickle.dump(cells, f)
    return cells


class Timing:
    """A netlist's arrival times: at[net] is its rise's and its fall's, ps."""

    def __init__(self, netlist, top, cells):
        with open(netlist) as f:
            module = json.load(f)["modules"][top]
        self.cells = cells
        self.names = {}
        for name, net in module["netnames"].items():
            for i, bit in enumerate(net["bits"]):
                if isinstance(bit, int):
                    known = self.names.get(bit)
                    rank = (net["hide_name"], name.count("."), len(name))
                    if known is None or rank < known[0]:
                        self.names[bit] = (rank, name, i)
        count = max(self.names, default=1) + 1
        self.load = np.zeros(count)
        self.fanout = np.zeros(count, int)
        self.at = np.full((count, 2), -np.inf)
        self.slew = np.full((count, 2), IN_SLEW)
        self.area = 0.0
        self.flops = self.gates = 0
        self.ram_bits = {}
        self.ends = []  # (net, setup, name, kind)
        self.starts = {}
        self._cells(module)
        self._ports(module)
        self._trees()
        self._flops()
        self._propagate()

    def name(self, bit):
        _, name, i = self.names.get(bit, (None, f"net{bit}", 0))
        return f"{name}[{i}]"

    def _pin(self, bit, cap):
        if isinstance(bit, int):
            self.load[bit] += cap + WIRE_FF
            self.fanout[bit] += 1

    def _cells(self, module):
        self.arcs = []
        self.inverse = {}
        flops = []
        for name, cell in module["cells"].items():
            kind, pins = cell["type"], cell["connections"]
            if kind == "$mem_v2":
                p = cell["parameters"]
                width, size = int(p["WIDTH"], 2), int(p["SIZE"], 2)
                self.ram_bits[name] = (size, width)
                for pin, bits in pins.items():
                    for bit in bits:
                        if pin == "RD_DATA" and isinstance(bit, int):
                            self.at[bit] = RAM_ACCESS
                            self.slew[bit] = RAM_SLEW
                            self.starts[bit] = name + " (RAM)"
                        elif isinstance(bit, int) and not pin.endswith("CLK"):
                            self._pin(bit, RAM_PIN_FF)
                            self.ends.append((bit, RAM_SETUP, f"{name} (RAM) {pin}"))
                continue
            if kind not in self.cells:
                self._block(name, cell)
                continue
            lib = self.cells[kind]
            self.area += lib["area"]
            for pin, cap in lib["cap"].items():
                if pin in pins and pin != "CLK":
                    self._pin(pins[pin][0], cap)
            if "CLK" in lib["cap"]:
                self.flops += 1
                flops.append((lib, pins))
                continue
            self.gates += 1
            if kind.startswith("INV"):
                self.inverse[pins["A"][0]] = pins["Y"][0]
            for (frm, to, sense), table in lib["arcs"].items():
                a, y = pins[frm][0], pins[to][0]
                if isinstance(a, int) and isinstance(y, int):
                    self.arcs.append((a, y, sense, id(table)))
        self.tables = {id(t): t for lib in self.cells.values() for t in lib["arcs"].values()}
        self.flop_pins = flops

    def _flops(self):
        """Each flip-flop's output, a start, and its input, an end."""
        for lib, pins in self.flop_pins:
            q = pins.get("QN", pins.get("Q"))[0]
            named = self.inverse.get(q, q)
            if self.names.get(named, ((1,),))[0][0]:
                named = q
            label = self.name(named)
            (_, table), = [(k, t) for k, t in lib["arcs"].items() if k[0] == "CLK"][:1]
            for edge in (0, 1):
                self.at[q, edge] = self._look(table, edge, IN_SLEW, self.load[q]) + self.tree[q]
                self.slew[q, edge] = self._look(table, 2 + edge, IN_SLEW, self.load[q])
            self.starts[q] = label
            if isinstance(pins["D"][0], int):
                self.ends.append((pins["D"][0], lib["setup"], label))

    def _block(self, name, cell):
        """A block timed by itself: its outputs start paths and its inputs
        end them, as the chip's ports do."""
        for pin, bits in cell["connections"].items():
            for i, bit in enumerate(bits):
                if not isinstance(bit, int):
                    continue
                if cell["port_directions"][pin] == "output":
                    self.at[bit] = 0.0
                    self.starts[bit] = f"{name}.{pin}[{i}] (block)"
                else:
                    self._pin(bit, PORT_FF)
                    self.ends.append((bit, 0.0, f"{name}.{pin}[{i}] (block)"))

    @staticmethod
    def _look(table, which, slew, load):
        x, y, v = table
        return float(interpolate(np.array([x]), np.array([y]), v[None, which],
                                 np.array([slew]), np.array([load]))[0])

    def _trees(self):
        """The buffers of the nets of many pins, and the delay they add."""
        self.tree = np.zeros(len(self.load))
        for bit in np.flatnonzero(self.fanout > FAN):
            pins, levels = int(self.fanout[bit]), 0
            while pins > FAN:
                pins, levels = -(-pins // FAN), levels + 1
            self.tree[bit] = levels * BUFFER_PS
            self.load[bit] = pins * (BUFFER_FF + WIRE_FF)

    def _ports(self, module):
        for name, port in module["ports"].items():
            for i, bit in enumerate(port["bits"]):
                if not isinstance(bit, int):
                    continue
                if port["direction"] == "input":
                    self.at[bit] = np.maximum(self.at[bit], 0.0)
                    self.starts.setdefault(bit, f"{name}[{i}] (port)")
                else:
                    self.load[bit] += PORT_FF
                    self.ends.append((bit, 0.0, f"{name}[{i}] (port)"))

    def _propagate(self):
        arcs = self.arcs
        frm = np.array([a[0] for a in arcs])
        to = np.array([a[1] for a in arcs])
        sense = np.array([("positive_unate", "negative_unate").index(a[2])
                          if a[2] != "non_unate" else 2 for a in arcs])
        order = {t: i for i, t in enumerate({a[3] for a in arcs})}
        which = np.array([order[a[3]] for a in arcs])
        x = np.array([self.tables[t][0] for t in order])
        y = np.array([self.tables[t][1] for t in order])
        v = np.array([self.tables[t][2] for t in order])

        level = np.zeros(len(self.load), int)
        for _ in range(2000):
            new = level.copy()
            np.maximum.at(new, to, level[frm] + 1)
            if (new == level).all():
                break
            level = new
        else:
            raise ValueError("a combinational loop")
        self.depth = int(level.max())

        self.via = np.full((len(self.load), 2, 2), -1)  # the net and edge before
        by_level = np.argsort(level[to], kind="stable")
        bounds = np.searchsorted(level[to][by_level], np.arange(1, self.depth + 2))
        for lo, hi in zip(bounds[:-1], bounds[1:]):
            some = by_level[lo:hi]
            for edge in (0, 1):
                for before in (0, 1):
                    s = sense[some]
                    now = some[(s == 2) | (s == (0 if edge == before else 1))]
                    if not len(now):
                        continue
                    a, b, w = frm[now], to[now], which[now]
                    slew, load = self.slew[a, before], self.load[b]
                    when = (self.at[a, before] + self.tree[b]
                            + interpolate(x[w], y[w], v[w, edge], slew, load))
                    out = interpolate(x[w], y[w], v[w, 2 + edge], slew, load)
                    # The latest of each net's, which goes last.
                    last = np.argsort(when, kind="stable")
                    later = when[last] > self.at[b[last], edge]
                    last = last[later]
                    self.at[b[last], edge] = when[last]
                    self.slew[b[last], edge] = out[last]
                    self.via[b[last], edge, 0] = a[last]
                    self.via[b[last], edge, 1] = before

    def path(self, bit):
        """The nets of the longest path to `bit`, with their arrivals."""
        edge = int(self.at[bit].argmax())
        nets = []
        while True:
            nets.append((bit, float(self.at[bit, edge]), float(self.slew[bit, edge])))
            before, was = self.via[bit, edge]
            if before < 0 or bit in self.starts:
                return nets[::-1]
            bit, edge = int(before), int(was)

    def worst(self):
        """Paths' ends, the worst first: (ps, start, end, nets), one for each
        pair of registers, whatever their bits."""
        need = sorted(((float(self.at[b].max()) + setup, b, name) for b, setup, name in self.ends),
                      key=lambda e: -e[0])
        seen = set()
        for ps, bit, end in need:
            if ps == -np.inf:
                return
            nets = self.path(bit)
            start = self.starts.get(nets[0][0], self.name(nets[0][0]))
            pair = tuple(re.sub(r"\[\d+\]", "[]", n) for n in (start, end))
            if pair not in seen:
                seen.add(pair)
                yield ps, start, end, nets


def interpolate(x, y, v, slew, load):
    """Each table's value at (slew, load), past its ends along its last cell."""
    n = np.arange(len(v))
    i = np.clip((x <= slew[:, None]).sum(1) - 1, 0, x.shape[1] - 2)
    j = np.clip((y <= load[:, None]).sum(1) - 1, 0, y.shape[1] - 2)
    p = (slew - x[n, i]) / (x[n, i + 1] - x[n, i])
    q = (load - y[n, j]) / (y[n, j + 1] - y[n, j])
    return ((1 - p) * ((1 - q) * v[n, i, j] + q * v[n, i, j + 1])
            + p * ((1 - q) * v[n, i + 1, j] + q * v[n, i + 1, j + 1]))

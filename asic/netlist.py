"""A netlist Yosys mapped to a Liberty library, made ready for OpenSTA: its
nets of many pins given buffers, as layout would, and its RAMs and the blocks
left out of it given timing.

There is no placement yet, so a net's wire is WIRE_FF for each pin it goes to,
and its resistance is left out."""

import json
import re

WIRE_FF = 1.7  # 10 um of ASAP7's average signal layer, 0.166 fF/um
PORT_FF = 4.0
FAN = 16  # the most pins a net goes to but through buffers
SLEW = 20.0
# A RAM's access and setup, ps: OpenROAD-flow-scripts' fakeram7_256x256, a
# macro of its ASAP7 platform, at the typical corner, whatever the RAM's size.
RAM_ACCESS, RAM_SETUP, RAM_PIN_FF = 227.0, 13.0, 2.0

RAM = "$mem_v2"


def read_cells(texts):
    """Each cell's area and outputs, of Liberty files' texts."""
    cells = {}
    for text in texts:
        for part in re.split(r"\n\s*cell\s*\(", text)[1:]:
            name = part[:part.index(")")].strip().strip('"')
            area = float(re.search(r"\n\s*area\s*:\s*([\d.]+)", part)[1])
            pins = re.split(r"\n\s*pin\s*\(", part)[1:]
            cells[name] = area, {p[:p.index(")")].strip().strip('"') for p in pins
                                 if re.search(r'\bdirection\s*:\s*"?output', p)}
    return cells


class Netlist:
    def __init__(self, path, top, cells, vt):
        with open(path) as f:
            module = json.load(f)["modules"][top]
        self.lib = cells
        self.cells = [(n, c["type"], c["connections"], c.get("port_directions", {}), c["parameters"])
                      for n, c in module["cells"].items()]
        self.ports = [(p["direction"], bit, f"{name}[{i}]") for name, p in module["ports"].items()
                      for i, bit in enumerate(p["bits"]) if isinstance(bit, int)]
        self._names(module)
        kinds = [k for _, k, *_ in self.cells if k in cells]
        self.area = sum(cells[k][0] for k in kinds)
        self.flops = sum(k.startswith("DFF") for k in kinds)
        self.gates = len(kinds) - self.flops
        self.ram_bits = [int(p["WIDTH"], 2) * int(p["SIZE"], 2)
                         for _, k, _, _, p in self.cells if k == RAM]
        self.buffers = 0
        self._buffer(f"BUFx6f_ASAP7_75t_{vt}")

    def _names(self, module):
        """Each net's best name, the RTL's if it has one."""
        self.names = {}
        for name, net in module["netnames"].items():
            for i, bit in enumerate(net["bits"]):
                rank = (net["hide_name"], name.count("."), len(name)), f"{name}[{i}]"
                if isinstance(bit, int) and (bit not in self.names or rank < self.names[bit]):
                    self.names[bit] = rank
        self.inverse = {}
        for _, kind, pins, *_ in self.cells:
            if kind.startswith("INV") and pins["Y"][0] in self.names:
                self.inverse.setdefault(pins["A"][0], []).append(pins["Y"][0])

    def _register(self, pins):
        """A flip-flop's name, which may be that of its output inverted."""
        q = pins.get("QN", pins.get("Q"))[0]
        named = [self.names[b] for b in (q, *self.inverse.get(q, ())) if b in self.names]
        return min(named)[1] if named else f"net{q}"

    def _is_output(self, kind, pin, directions):
        if kind == RAM:
            return pin == "RD_DATA"
        return pin in self.lib[kind][1] if kind in self.lib else directions[pin] == "output"

    def _is_clock(self, kind, pin):
        if kind == RAM:
            return pin.endswith("_CLK")
        return pin == "CLK" if kind in self.lib else pin == "clk"

    def _buffer(self, kind):
        nets = [b for _, _, pins, *_ in self.cells for bits in pins.values() for b in bits]
        spare = max((b for b in nets + [p[1] for p in self.ports] if isinstance(b, int)), default=0)
        sinks = {}
        for _, k, pins, directions, _ in self.cells:
            for pin, bits in pins.items():
                if self._is_output(k, pin, directions) or self._is_clock(k, pin):
                    continue
                for i, bit in enumerate(bits):
                    if isinstance(bit, int):
                        sinks.setdefault(bit, []).append((bits, i))
        for bit, pins in sinks.items():
            while len(pins) > FAN:
                above = []
                for at in range(0, len(pins), FAN):
                    spare += 1
                    for bits, i in pins[at:at + FAN]:
                        bits[i] = spare
                    buffer = {"A": [bit], "Y": [spare]}
                    self.cells.append((None, kind, buffer, {}, {}))
                    self.names[spare] = (9,), f"{self.names[bit][1]} (buffered)" if bit in self.names else ""
                    above.append((buffer["A"], 0))
                    self.buffers += 1
                pins = above

    def write(self, verilog, liberty):
        """The netlist, and its RAMs and blocks, whose reads or outputs begin
        paths and whose other pins end them. All clocks are one, `clk`."""
        def net(bit):
            return f"n{bit}" if isinstance(bit, int) else f"1'b{int(bit == '1')}"

        self.instances, body, macros = {}, [], []
        for n, (name, kind, pins, directions, _) in enumerate(self.cells):
            wires = []
            if kind in self.lib:
                for pin, bits in pins.items():
                    clock = self._is_clock(kind, pin)
                    wires.append(f".{pin}({'clk' if clock else net(bits[0])})")
                    if clock:
                        self.instances[f"c{n}"] = self._register(pins), {}
                if f"c{n}" not in self.instances:
                    y = next(pins[p][0] for p in self.lib[kind][1] if p in pins)
                    self.instances[f"c{n}"] = self.names.get(y, ((), ""))[1], {}
            else:
                ram, macro, of = kind == RAM, [], {}
                for pin, bits in pins.items():
                    if self._is_clock(kind, pin):
                        continue
                    for i, bit in enumerate(bits):
                        if isinstance(bit, int):
                            of[f"x{len(of)}"] = f" {pin}[{i}]"
                            wires.append(f".x{len(of) - 1}({net(bit)})")
                            macro.append((ram, self._is_output(kind, pin, directions)))
                self.instances[f"c{n}"] = f"{name} ({'RAM' if ram else 'block'})", of
                wires.append(".clk(clk)")
                kind = f"macro{n}"
                macros.append(self._macro(kind, macro))
            body.append(f"{kind} c{n} ({', '.join(wires)});")
        head = ["clk", *(f"p{i}" for i in range(len(self.ports)))]
        ports = ["input clk;"]
        for i, (direction, bit, _) in enumerate(self.ports):
            ports.append(f"{direction} p{i};")
            ports.append(f"assign n{bit} = p{i};" if direction == "input" else f"assign p{i} = n{bit};")
        with open(verilog, "w") as f:
            f.write("\n".join([f"module top ({', '.join(head)});", *ports, *body, "endmodule\n"]))
        with open(liberty, "w") as f:
            f.write("\n".join([LIBRARY, *macros, "}\n"]))

    @staticmethod
    def _macro(name, pins):
        def tables(**values):
            return " ".join(f'{k} (scalar) {{ values ("{v}"); }}' for k, v in values.items())

        text = [f"cell ({name}) {{ area : 0;", "pin (clk) { direction : input; clock : true; capacitance : 0; }"]
        for i, (ram, output) in enumerate(pins):
            if output:
                at = RAM_ACCESS if ram else 0
                text.append(f"pin (x{i}) {{ direction : output; timing () {{ related_pin : \"clk\"; "
                            "timing_type : rising_edge; timing_sense : non_unate; "
                            + tables(cell_rise=at, cell_fall=at, rise_transition=SLEW, fall_transition=SLEW)
                            + " } }")
            else:
                setup = RAM_SETUP if ram else 0
                text.append(f"pin (x{i}) {{ direction : input; capacitance : {RAM_PIN_FF if ram else PORT_FF}; "
                            "timing () { related_pin : \"clk\"; timing_type : setup_rising; "
                            + tables(rise_constraint=setup, fall_constraint=setup) + " } }")
        return "\n".join([*text, "}"])

    def pin_name(self, pin):
        """What a pin or port of the netlist as written is in the RTL."""
        if "/" not in pin:
            return f"{self.ports[int(pin[1:])][2]} (port)"
        instance, pin = pin.split("/")
        name, of = self.instances[instance]
        return name + of.get(pin, "")


LIBRARY = f"""library (macros) {{
delay_model : table_lookup; time_unit : "1ps"; voltage_unit : "1V"; current_unit : "1mA";
pulling_resistance_unit : "1kohm"; leakage_power_unit : "1pW"; capacitive_load_unit (1, ff);
nom_process : 1; nom_voltage : 0.7; nom_temperature : 25;
input_threshold_pct_rise : 50; input_threshold_pct_fall : 50;
output_threshold_pct_rise : 50; output_threshold_pct_fall : 50;
slew_lower_threshold_pct_rise : 10; slew_upper_threshold_pct_rise : 90;
slew_lower_threshold_pct_fall : 10; slew_upper_threshold_pct_fall : 90;
wire_load ("a_pin") {{ capacitance : {WIRE_FF}; resistance : 0; area : 0; slope : 1; fanout_length (1, 1); }}"""

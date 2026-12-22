#!/usr/bin/env python3
"""The chip's timing in a standard-cell library, ASAP7, before layout.

    ohm --config 400g synth
    asic/timing.py --config 400g

Yosys maps each of the chip's large blocks, by itself, to the library's cells,
netlist.py gives nets of many pins their buffers, and OpenSTA finds the
longest paths: it is `sta`, on the PATH. A path between two blocks is in neither whole: --whole maps the
chip as one, which takes some minutes.

How Yosys maps a block changes its longest path by a tenth and more, either
way. So it is mapped by each of RECIPES, the best is reported, and beside it
what the others came to: a block that only one of them has in time is not to
be counted on.

What is left out makes the chip look faster than it is: wires' resistance and
true lengths, the clock's skew, variation on the chip, and crosstalk. So this
finds the paths that cannot work, and does not sign off those that do.

The library is OpenROAD-flow-scripts', in $ORFS. It is a predictive 7 nm
one, for research, that no foundry makes: what it says of the chip is whether
its logic is of a depth that such a process could clock."""

import argparse
import glob
import gzip
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from netlist import SLEW, PORT_FF, Netlist, read_cells

HERE = os.path.dirname(os.path.abspath(__file__))
CHIP = os.path.dirname(HERE)
# Each block's module, where it is in the chip, and its own blocks, left out.
BLOCKS = {
    "esw": ("dpu0_esw", "u_esw", ["classify"]),
    "classify": ("dpu0_classify", "u_esw.u_classify", ["table"]),
    "table": ("dpu0_table", "u_esw.u_classify.u_table", []),
    "host": ("dpu0_fns", "u_host", ["host_net", "host_virtio"]),
    "host_net": ("virtio_net", "u_host.u_net", []),
    "host_virtio": ("virtio_pci", "u_host.u_virtio", []),
    "ecpf": ("dpu0_fns", "u_ecpf", ["ecpf_net", "ecpf_virtio"]),
    "ecpf_net": ("virtio_net", "u_ecpf.u_net", []),
    "ecpf_virtio": ("virtio_pci", "u_ecpf.u_virtio", []),
}

# abc's: restructured and mapped for depth, then sized for its loads. Its own
# buffering makes chains of them, so netlist.py does that.
SIZE = "topo;upsize,-D,{ps};dnsize,-D,{ps}"
RECIPES = {
    "dch": f"&get,-n;&st;&dch;&nf;&put;{SIZE}",
    "if-synch2": f"&get,-n;&st;&if,-g,-K,6;&synch2;&nf;&put;{SIZE}",
}


def arguments():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--config", help="the chip's configuration, already synthesized by ohm synth")
    p.add_argument("--corner", default="TT", choices=("TT", "SS"),
                   help="typical, 0.7 V and 25 C, or slow, 0.63 V and 100 C (default: TT)")
    p.add_argument("--vt", default="R", choices=("R", "L", "SL"), help="threshold (default: R)")
    p.add_argument("--clock", type=float, default=1000, help="the clock's period, ps")
    p.add_argument("--margin", type=float, default=100,
                   help="ps of it kept for skew, variation and wires' resistance")
    p.add_argument("--paths", type=int, default=12, help="paths to list of each block")
    p.add_argument("--nets", action="store_true", help="list the cells of each block's longest")
    p.add_argument("--whole", action="store_true", help="the chip as one")
    p.add_argument("--recipe", action="append", choices=RECIPES, help="map by this one only")
    p.add_argument("--check", action="store_true", help="fail if a path is too long")
    p.add_argument("blocks", nargs="*", help=f"of {', '.join(BLOCKS)} (default: all)")
    return p.parse_args()


def sources(out):
    """What ohm synth gave Yosys to read."""
    try:
        with open(f"{out}/synth/yosys.log") as f:
            return re.search(r"`(read_slang [^;]*)", f.read())[1]
    except (OSError, TypeError):
        sys.exit(f"no synthesis in {out}: run ohm synth first, with the same --config")


def library(orfs, corner, vt):
    d = f"{orfs}/flow/platforms/asap7/lib/NLDM"
    paths = sorted(p for p in glob.glob(f"{d}/asap7sc7p5t_*_{vt}VT_{corner}_nldm_2*") if "FAKE" not in p)
    if len(paths) != 5:
        sys.exit(f"no ASAP7 library in {orfs}: set ORFS to a checkout of OpenROAD-flow-scripts")
    return paths


def map_block(yosys, read, block, recipe, tmp, libs, clock):
    """The block's netlist of the library's cells, and its top module."""
    def module(b):
        return "{}$dpu0.{}".format(*BLOCKS[b][:2])

    top = module(block) if block in BLOCKS else "dpu0"
    within = [f"blackbox {module(b)}" for b in BLOCKS[block][2]] if block in BLOCKS else []
    dff = next(p for p in libs if "_SEQ_" in p)
    comb = " ".join(f"-liberty {p}" for p in libs if p != dff)
    # Cells OpenROAD-flow-scripts leaves out too: drives too weak to route.
    unused = " ".join(f"-dont_use {c}" for c in ("*x1p*", "*xp*"))
    netlist = f"{tmp}/mapped.json"
    # Kogge-Stone's adders, the shallowest, as a path in need would have.
    script = "; ".join([
        f"{read} --keep-hierarchy", *within, f"hierarchy -top {top}",
        "synth -flatten -run :fine", "opt -fast -full", "memory_map -attr !ram_block",
        "opt -full", "techmap -map +/techmap.v -map +/choices/kogge-stone.v",
        "opt -fast", f"dfflibmap -liberty {dff}", "opt -fast",
        f"abc {comb} {unused} -script +{RECIPES[recipe].format(ps=int(clock))}", "setundef -zero",
        "opt_clean -purge", f"write_json {netlist}",
    ])
    ran = subprocess.run([yosys, "-m", "slang", "-q", "-l", f"{tmp}/yosys.log", "-p", script],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if ran.returncode:
        raise RuntimeError(f"{block}: {ran.stderr[-2000:]}")
    return netlist, top


def time_block(sta, net, tmp, libs, clock):
    """OpenSTA's paths' ends, the worst first: (ps, start, end), one for each
    pair of registers, whatever their bits, with how many gates; and
    its report of the longest."""
    net.write(f"{tmp}/net.v", f"{tmp}/macros.lib")
    script = "\n".join([
        *(f"read_liberty {p}" for p in libs), f"read_liberty {tmp}/macros.lib",
        f"read_verilog {tmp}/net.v", "link_design top",
        f"create_clock -name clk -period {clock} [get_ports clk]",
        f"set_clock_transition {SLEW} [get_clocks clk]",
        "set_wire_load_model -name a_pin -library macros", "set_wire_load_mode top",
        "set in {}",
        "foreach p [all_inputs -no_clocks] { lappend in $p }",
        "if {[llength $in]} { set_input_delay 0 -clock clk $in",
        f"  set_input_transition {SLEW} $in }}",
        "set_output_delay 0 -clock clk [all_outputs]", f"set_load {PORT_FF} [all_outputs]",
        f"set f [open {tmp}/ends w]",
        "foreach p [find_timing_paths -path_delay max -group_path_count 10000000 -endpoint_path_count 1] {",
        '  puts $f "[get_property $p slack] [get_full_name [get_property $p startpoint]] '
        '[get_full_name [get_property $p endpoint]] [llength [get_property $p points]]"',
        "}", "close $f",
        f"report_checks -path_delay max -format full -fields {{slew capacitance fanout}} > {tmp}/longest",
        "exit"])
    with open(f"{tmp}/run.tcl", "w") as f:
        f.write(script)
    ran = subprocess.run([sta, "-no_init", "-no_splash", "-exit", f"{tmp}/run.tcl"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if ran.returncode or re.search(r"^Error", ran.stdout, re.M) or not os.path.exists(f"{tmp}/longest"):
        raise RuntimeError(f"OpenSTA: {ran.stdout[-2000:]}")
    found, seen = [], set()
    with open(f"{tmp}/ends") as f:
        ends = [(clock - float(slack), start, end, int(points)) for slack, start, end, points
                in map(str.split, f)]
    if not ends:
        raise RuntimeError("OpenSTA found no paths")
    for ps, start, end, points in sorted(ends, key=lambda e: -e[0]):
        start, end = net.pin_name(start), net.pin_name(end)
        pair = tuple(re.sub(r"\[\d+\]", "[]", n) for n in (start, end))
        if pair not in seen:
            seen.add(pair)
            found.append((ps, start, end, points // 2 - 1))
    with open(f"{tmp}/longest") as f:
        longest = re.sub(r"\bc\d+/\w+ \((\w+)\)",
                         lambda m: f"{m[1]}  {net.pin_name(m[0].split()[0])}", f.read())
    return found, longest


def main():
    args = arguments()
    out = f"{CHIP}/target" + (f"/config/{args.config}" if args.config else "")
    read = sources(out)
    libs = library(os.environ.get("ORFS", "OpenROAD-flow-scripts"), args.corner, args.vt)
    texts = []
    for path in libs:
        with (gzip.open if path.endswith(".gz") else open)(path, "rt") as f:
            texts.append(f.read())
    cells = read_cells(texts)
    yosys, sta = os.environ.get("YOSYS", "yosys"), shutil.which("sta")
    if not sta:
        sys.exit("no sta on the PATH: install OpenSTA, https://github.com/parallaxsw/OpenSTA")
    limit = args.clock - args.margin
    blocks = ["chip"] if args.whole else args.blocks or list(BLOCKS)
    recipes = args.recipe or list(RECIPES)
    cache = f"{CHIP}/target/asic"
    os.makedirs(cache, exist_ok=True)

    def one(block, recipe):
        began = time.time()
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            net = Netlist(*map_block(yosys, read, block, recipe, tmp, libs, args.clock), cells, args.vt)
            paths, longest = time_block(sta, net, tmp, libs, args.clock)
        return paths, longest, net, time.time() - began

    late = False
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as pool:
        runs = {b: {r: pool.submit(one, b, r) for r in recipes} for b in blocks}
        for block, by in runs.items():
            try:
                done = {r: run.result() for r, run in by.items()}
            except RuntimeError as e:
                pool.shutdown(cancel_futures=True)
                sys.exit(str(e))
            best = min(done, key=lambda r: done[r][0][0][0])
            paths, longest, net, took = done[best]
            over = sum(p[0] > limit for p in paths)
            late |= over > 0
            others = ", ".join(f"{done[r][0][0][0]:.0f} by {r}" for r in done if r != best)
            print(f"\n{block}: {paths[0][0]:.0f} ps by {best}{f' ({others})' if others else ''}, "
                  f"{1e3 / (paths[0][0] + args.margin):.2f} GHz with {args.margin:.0f} ps of margin; "
                  f"{over} of {len(paths)} register pairs over {limit:.0f} ps\n"
                  f"  {net.gates:,} gates, {net.buffers:,} buffers, {net.flops:,} flip-flops, "
                  f"{net.area:,.0f} um2 without buffers, {len(net.ram_bits)} RAMs of "
                  f"{sum(net.ram_bits) / 8192:,.0f} KiB ({took:.0f} s)")
            for ps, start, end, gates in paths[:args.paths]:
                print(f"  {ps:6.0f} ps {gates:3} gates  {start}  ->  {end}")
            if args.nets:
                print(longest)
    return args.check and late


if __name__ == "__main__":
    sys.exit(main())

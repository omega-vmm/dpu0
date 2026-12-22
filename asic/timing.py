#!/usr/bin/env python3
"""The chip's timing in a standard-cell library, ASAP7, before layout.

    ohm --config 400g synth
    asic/timing.py --config 400g

Yosys maps each of the chip's large blocks, all at once and each by itself,
to the library's cells, and sta.py finds its longest paths. A path between
two blocks is in neither whole: --whole maps the chip as one, which takes
some minutes.

The library is OpenROAD-flow-scripts', in $ORFS. It is a predictive 7 nm
one, for research, that no foundry makes: what it says of the chip is whether
its logic is of a depth that such a process could clock."""

import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import sta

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

# abc: restructured and mapped for depth, then sized for its loads. Its own
# buffering makes chains of them; sta.py has a net of many pins as a tree.
ABC = "&get,-n;&st;&dch;&nf;&put;topo;upsize,-D,{ps};dnsize,-D,{ps}"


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
    p.add_argument("--nets", action="store_true", help="list the nets of each block's longest")
    p.add_argument("--whole", action="store_true", help="the chip as one")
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


def map_block(yosys, read, block, tmp, libs, clock):
    """The block's netlist of the library's cells, and its top module."""
    def module(b):
        return "{}$dpu0.{}".format(*BLOCKS[b][:2])

    top = module(block) if block in BLOCKS else "dpu0"
    within = [f"blackbox {module(b)}" for b in BLOCKS[block][2]] if block in BLOCKS else []
    dff = next(p for p in libs if "_SEQ_" in p)
    comb = " ".join(f"-liberty {p}" for p in libs if p != dff)
    # Cells OpenROAD-flow-scripts leaves out too: drives too weak to route.
    unused = " ".join(f"-dont_use {c}" for c in ("*x1p*", "*xp*"))
    netlist, log = f"{tmp}/{block}.json", f"{tmp}/{block}.log"
    script = "; ".join([
        f"{read} --keep-hierarchy", *within, f"hierarchy -top {top}",
        "synth -flatten -run :fine", "opt -fast -full", "memory_map -attr !ram_block",
        "opt -full", "techmap", "opt -fast", f"dfflibmap -liberty {dff}", "opt -fast",
        f"abc {comb} {unused} -script +{ABC.format(ps=int(clock))}", "setundef -zero",
        "opt_clean -purge", f"write_json {netlist}",
    ])
    ran = subprocess.run([yosys, "-m", "slang", "-q", "-l", log, "-p", script],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if ran.returncode:
        sys.exit(f"{block}: {ran.stderr[-2000:]}")
    return netlist, top


def main():
    args = arguments()
    out = f"{CHIP}/target" + (f"/config/{args.config}" if args.config else "")
    read = sources(out)
    libs = library(os.environ.get("ORFS", "OpenROAD-flow-scripts"), args.corner, args.vt)
    cache = f"{CHIP}/target/asic"
    os.makedirs(cache, exist_ok=True)
    cells = sta.read_library(libs, f"{cache}/{args.vt}VT_{args.corner}.pickle")
    yosys = os.environ.get("YOSYS", "yosys")
    limit = args.clock - args.margin
    blocks = ["chip"] if args.whole else args.blocks or list(BLOCKS)

    def one(block):
        began = time.time()
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            netlist, top = map_block(yosys, read, block, tmp, libs, args.clock)
            return sta.Timing(netlist, top, cells), time.time() - began

    late = False
    with ThreadPoolExecutor(len(blocks)) as pool:
        for block, (t, took) in zip(blocks, pool.map(one, blocks)):
            bits = sum(a * b for a, b in t.ram_bits.values())
            paths = list(t.worst())
            over = [p for p in paths if p[0] > limit]
            late |= bool(over)
            print(f"\n{block}: {paths[0][0]:.0f} ps, {1e3 / (paths[0][0] + args.margin):.2f} GHz with "
                  f"{args.margin:.0f} ps of margin; {len(over)} of {len(paths)} register pairs over "
                  f"{limit:.0f} ps\n  {t.gates:,} gates, {t.flops:,} flip-flops, {t.area:,.0f} um2, "
                  f"{len(t.ram_bits)} RAMs of {bits / 8192:,.0f} KiB ({took:.0f} s)")
            for ps, start, end, nets in paths[:args.paths]:
                print(f"  {ps:6.0f} ps {len(nets) - 1:3} gates  {start}  ->  {end}")
            if args.nets:
                for bit, at, slew in paths[0][3]:
                    print(f"      {at:6.0f} ps, slew {slew:4.0f}, {t.fanout[bit]:4} pins, "
                          f"{t.load[bit]:5.0f} fF  {t.name(bit)}")
    return args.check and late


if __name__ == "__main__":
    sys.exit(main())

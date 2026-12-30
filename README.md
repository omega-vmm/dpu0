# dpu0

A DPU on PCI Express, in the shape of NVIDIA's BlueField-3, built with
[ohm](https://github.com/omega-vmm/ohm). Its host sees virtio-net functions;
its own OS runs Open vSwitch, whose flows the chip takes over in hardware.

```sh
cargo install --git https://github.com/omega-vmm/ohm ohm

ohm test --sim   # the RTL, on a simulated root complex
ohm up           # a lab: a guest for the host and one for the DPU's OS
ohm ci           # every test, in a fresh lab
ohm synth
```

A lab needs Docker, and on Linux `/dev/kvm`. It runs on macOS on Apple silicon
too.

## The chip

dpu0 has two PCI Express links and an Ethernet uplink.

- **The host's link** has a virtio-net PF and 2 VFs, driven by Linux's own
  `virtio_net`.
- **The DPU's link**, `ecpf`, has the eSwitch manager, driven by
  [`driver/`](driver) in the DPU's OS.

Between them is the eSwitch. The uplink and each of the host's functions is a
vport of it, and each vport has a representor, a network interface, in the
DPU's OS. A frame that no rule takes goes up its vport's representor, to
software. The driver puts tc flower rules in the flow table, and the
connections conntrack has established in the exact table, and frames that match
are forwarded, replicated, dropped and counted in hardware.

| | |
| --- | --- |
| [`rtl/dpu0_esw.sv`](rtl/dpu0_esw.sv) | The eSwitch: packet buffer, classifier and queues |
| [`rtl/dpu0_parser.sv`](rtl/dpu0_parser.sv) | The parser, its program loaded at run time |
| [`rtl/dpu0_slots.sv`](rtl/dpu0_slots.sv) | The packet buffer's free slots |
| [`rtl/dpu0_table.sv`](rtl/dpu0_table.sv) | The flow table, ternary |
| [`rtl/dpu0_classify.sv`](rtl/dpu0_classify.sv) | The classifier, a pipeline of a frame a cycle |
| [`rtl/dpu0_exact.sv`](rtl/dpu0_exact.sv) | The exact table, connections' too, a hash table in RAM |
| [`rtl/dpu0_flows.sv`](rtl/dpu0_flows.sv) | The exact table in the DPU's memory, of which that is then a cache |
| [`rtl/dpu0_dma.sv`](rtl/dpu0_dma.sv) | Its share of the DPU's link |
| [`rtl/dpu0_keysets.sv`](rtl/dpu0_keysets.sv) | What of a frame's key it is looked up there by |
| [`rtl/dpu0_edit.sv`](rtl/dpu0_edit.sv) | What is done to the headers of a frame forwarded |
| [`rtl/dpu0_counters.sv`](rtl/dpu0_counters.sv) | The rules' and connections' counters |
| [`rtl/dpu0_tally.sv`](rtl/dpu0_tally.sv) | Half of each counter, in RAM |
| [`rtl/dpu0_ctrl.sv`](rtl/dpu0_ctrl.sv) | The controlq, and its commands |
| [`driver/flower.c`](driver/flower.c) | tc flower and conntrack offload |
| [`driver/exact.c`](driver/exact.c) | The exact table's entries, in memory or in the chip |
| [`driver/program.c`](driver/program.c) | P4 programs, by devlink, and their entries |
| [`p4/`](p4) | The P4 compiler, its tests, the tool for a program's entries, and programs |
| [`tests/`](tests) | The RTL's tests, in Rust |
| [`asic/timing.py`](asic/timing.py) | An estimate of the chip's timing in a 7 nm library, before layout, by OpenSTA, which is to be on the `PATH` |
| [`guest/dpu0-e2e`](guest/dpu0-e2e) | The lab's check, of Open vSwitch's offload from both sides |

Each file's design notes are in its header comment.

## Its parser

The parser runs a program, as a P4 parser compiles to: rows matched, in each
of its steps, against the state it is in and four bytes of the header it is
at, which put fields in the flow table's key. From reset it has the one that
the driver's rules are for. Commands on the controlq write another and swap
it in between two frames ([`rtl/dpu0_ctrl.sv`](rtl/dpu0_ctrl.sv) has their
layout). It sees a frame's first 64 bytes, and fills a key of `KEY_BYTES`: 32,
64 or 128, of which the driver's rules take 32.

## P4

[`p4/dpu0-p4c`](p4/dpu0-p4c) compiles a P4 program, for v1model, by
[p4c](https://github.com/p4lang/p4c), which it runs in Docker if it is not
installed. The driver loads the program, and
[`p4/dpu0-p4ctl`](p4/dpu0-p4ctl) puts entries in its tables:

```sh
p4/dpu0-p4c --config 400g p4/switch.p4   # switch.p4b, and its tables, switch.json

# In the DPU's OS:
cp p4/switch.p4b /lib/firmware/
devlink dev flash pci/0000:01:00.0 file switch.p4b
p4/dpu0-p4ctl p4/switch.json set acl ipv4.dst=10.9.0.0/16 -- drop
p4/dpu0-p4ctl p4/switch.json set mac vlan.vid=7 eth.dst=02:00:00:00:00:0a -- forward 1
p4/dpu0-p4ctl p4/switch.json count mac vlan.vid=7 eth.dst=02:00:00:00:00:0a
```

A frame goes through up to three tables: a ternary one, one of exact matches,
and another ternary one. Their actions forward it to a port or drop it, or go
on to the next table, and a frame that none does either to takes the slow
path. What the chip has no way to do, dpu0-p4c refuses, with the reason.

An action that forwards may rewrite headers, as [`p4/router.p4`](p4/router.p4)
does: whole bytes, to a parameter, a constant or other headers' bytes, or a byte
with a constant added, as a TTL is less one. The chip does it by one of `EDITS`
edits ([`rtl/dpu0_edit.sv`](rtl/dpu0_edit.sv)), each up to 4 runs of bytes and
24 bytes of data, which entries that rewrite alike share. It makes up IPv4's
checksum for what it writes, but not UDP's or TCP's, so NAT is not to be had
yet. No header is added or taken off, and the egress is to do nothing.

The driver's own rules, Open vSwitch's, are for the program from reset, so it
has either them or a P4 program, and its next probe puts the first back.

## Its exact table

The exact table, of connections or a P4 program's entries, is in the memory of
the DPU's OS, and the chip has those in use in a cache of `CONNS`. The driver
allocates it as it loads, `table_entries` of 64 bytes each: 65,536 unless told
otherwise, up to 16,777,216 if there is as much memory in one piece, half as
many until there is, or 0 for the chip's own alone.

A frame whose entry is not cached waits, one of `PARK`, while the chip reads
the entry's set over the link, and then goes on through the switch
([`rtl/dpu0_flows.sv`](rtl/dpu0_flows.sv)). Those that may be of its flow wait
behind it, and other frames go ahead. One for which there is no place to wait
is dropped, and register `LOST` counts it: so no more
than `PARK` frames may miss in the time that memory takes, 32 in some 500 cycles
at 400g. A set of the
table takes four entries, and an entry past them is refused.

## Its size

`[chip.params]` of [`ohm.toml`](ohm.toml) has the chip small, for simulation.
`[chip.config.400g]` has the eSwitch and virtqueues of a 400 Gb/s uplink, and
`ohm --config 400g` checks, tests or synthesizes that:

| | Small | 400g |
| --- | --- | --- |
| Rules | 16 | 64 |
| Entries of the exact table in the chip, one a connection's direction | 1,024 | 32,768 |
| Frames that may wait for one that is in memory | 16 | 32 |
| Bytes of a match there | 16 | 40 |
| Edits of a frame's headers | 64 | 1,024 |
| Frames a queue holds | 8 | 32 |
| Packet buffer, 2 KiB slots | 128 | 256 |
| Parser's rows, and its steps | 32, 4 | 32, 4 |
| Bytes of a frame's key | 32 | 64 |
| Its bandwidth each way, a cycle | 64 bytes | 256 bytes |
| Descriptors a virtqueue has | 128 | 256 |
| Chains of one under way at once | 4 | 128 |

The driver reads the tables' sizes from the chip.

At 400g, 1,514-byte frames go through the switch both ways at once, one every
31 cycles each way, with memory 500 cycles off: 400 Gb/s at 1 GHz, which is a
target and not a timing result. That is measured at the chip's AXI port. The
PCIe bridge's link side is 64 bits wide, about 64 Gb/s at that clock, and does
not scale yet.

`asic/timing.py` estimates the timing before layout: Yosys maps each block to
ASAP7, a predictive 7 nm library that no foundry makes, and OpenSTA finds its
longest path. 1 GHz leaves 900 ps of a cycle, with 100 ps kept back. At 400g,
in the typical corner:

| | Longest path, ps |
| --- | --- |
| Exact table's keysets | 598 |
| Its share of the DPU's link | 662 |
| Exact table, in the chip | 677 |
| Classifier and counters | 695 |
| virtio-net, the host's | 725 |
| Flow table | 778 |
| Editor | 784 |
| Parser | 837 |
| Exact table, in memory | 846 |
| eSwitch's buffers and queues | 897 |
| Virtqueue engine, the host's | 905 |

So the eSwitch is within 1 GHz, its parser, its buffers and the exact table in
memory by less than the 10% or so that chance moves these, and the virtqueue
engine is 5 ps over. In the slow corner nothing is: the keysets are 5 ps over,
the link's share takes 1,016, the exact table 1,034, the classifier 1,083,
virtio-net 1,150, the flow table 1,169, the editor 1,212, the parser 1,293, the
exact table in memory 1,326, the virtqueue engine 1,401 and the buffers 1,409.
Wires' true lengths and paths between blocks are not in these.

## License

[MIT](LICENSE); the driver is GPL-2.0 or MIT.

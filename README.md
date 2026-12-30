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
| [`rtl/dpu0_keysets.sv`](rtl/dpu0_keysets.sv) | What of a frame's key it is looked up there by |
| [`rtl/dpu0_counters.sv`](rtl/dpu0_counters.sv) | The rules' and connections' counters |
| [`rtl/dpu0_tally.sv`](rtl/dpu0_tally.sv) | Half of each counter, in RAM |
| [`rtl/dpu0_ctrl.sv`](rtl/dpu0_ctrl.sv) | The controlq, and its commands |
| [`driver/flower.c`](driver/flower.c) | tc flower and conntrack offload |
| [`driver/program.c`](driver/program.c) | The parser's program, by devlink |
| [`p4/`](p4) | The P4 compiler, its tests, and programs |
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

[`p4/dpu0-p4c`](p4/dpu0-p4c) compiles a P4 program's parser for it, by
[p4c](https://github.com/p4lang/p4c), which it runs in Docker if it is not
installed, and the driver loads that:

```sh
p4/dpu0-p4c --config 400g p4/ipv6.p4   # ipv6.p4b, and its key's layout, ipv6.key
cp p4/ipv6.p4b /lib/firmware/          # in the DPU's OS
devlink dev flash pci/0000:01:00.0 file ipv6.p4b
```

What the program's tables match is what goes in the key. The driver's own rules
are for the program from reset, so it has either them or another program, and
its next probe puts the first back. The rest of a P4 pipeline, its tables and
its actions, is still to come: until then only the RTL's tests put a P4
program's rules in the flow table.

## Its size

`[chip.params]` of [`ohm.toml`](ohm.toml) has the chip small, for simulation.
`[chip.config.400g]` has the eSwitch and virtqueues of a 400 Gb/s uplink, and
`ohm --config 400g` checks, tests or synthesizes that:

| | Small | 400g |
| --- | --- | --- |
| Rules | 16 | 64 |
| Entries in the exact table, one a connection's direction | 1,024 | 32,768 |
| Bytes of a match there | 16 | 40 |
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
| Exact table | 487 |
| Its keysets | 598 |
| Classifier and counters | 701 |
| Flow table | 717 |
| virtio-net, the host's | 725 |
| Parser | 837 |
| eSwitch's buffers and queues | 898 |
| Virtqueue engine, the host's | 905 |

So the eSwitch is within 1 GHz, its parser and buffers by less than the 10% or
so that chance moves these, and the virtqueue engine is 5 ps over. In the slow
corner only the exact table is, by 681 ps: the buffers take 1,412, the
virtqueue engine 1,401, the parser 1,293, virtio-net 1,150, the classifier
1,091, the flow table 1,075 and the keysets 905.
Wires' true lengths and paths between blocks are not in these.

## License

[MIT](LICENSE); the driver is GPL-2.0 or MIT.

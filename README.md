# dpu0

A virtual DPU on PCI Express, in the shape of NVIDIA's BlueField-3: a model in
Rust, built with [ohm](https://github.com/omega-vmm/ohm), to work on a DPU's
software and architecture with. It is not hardware, nor meant to be. Its host sees virtio-net functions;
its own OS runs Open vSwitch, whose flows the chip takes over in hardware.

```sh
cargo install --git https://github.com/omega-vmm/ohm ohm

ohm test --sim --model   # the chip, on a simulated root complex
ohm up --model           # a lab: a guest for the host and one for the DPU's OS
ohm ci --model           # every test, in a fresh lab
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
| [`model/lib.rs`](model/lib.rs) | The chip: its links and uplink about the switch, and its timing |
| [`model/link.rs`](model/link.rs) | A link's functions, and their queues |
| [`model/virtio.rs`](model/virtio.rs), [`model/queue.rs`](model/queue.rs) | virtio's registers and virtqueues |
| [`model/dma.rs`](model/dma.rs) | A link's reads and writes of memory |
| [`model/switch/`](model/switch) | The eSwitch, a crate of its own, of the standard library alone |
| [`model/switch/switch.rs`](model/switch/switch.rs) | What becomes of a frame, a command, and a read of memory |
| [`model/switch/parser.rs`](model/switch/parser.rs) | The parser, its program loaded at run time |
| [`model/switch/rules.rs`](model/switch/rules.rs) | The flow table, ternary |
| [`model/switch/exact.rs`](model/switch/exact.rs) | The exact table in the chip, connections' too |
| [`model/switch/memory.rs`](model/switch/memory.rs) | The exact table in the DPU's memory |
| [`model/switch/edit.rs`](model/switch/edit.rs) | What is done to the headers of a frame forwarded |
| [`model/switch/wire/`](model/switch/wire) | Every layout that software shares with the chip: commands, keys, entries, P4 programs |
| [`driver/flower.c`](driver/flower.c) | tc flower and conntrack offload |
| [`driver/exact.c`](driver/exact.c) | The exact table's entries, in memory or in the chip |
| [`driver/program.c`](driver/program.c) | P4 programs, by devlink, and their entries |
| [`p4/`](p4) | The P4 compiler, its tests, the tool for a program's entries, and programs |
| [`tests/`](tests) | The chip's tests |
| [`guest/dpu0-e2e`](guest/dpu0-e2e) | The lab's check, of Open vSwitch's offload from both sides |

Each file's design notes are in its header comment.

The model is loosely timed. DMA and the wire take the time that ohm's simulator
gives them, and a frame some 250 ns in the switch, but nothing waits for its
turn. So it shows what software sees of the chip, and nothing of a chip's
bandwidth, or of what it drops under load beyond its queues' length.

## Its parser

The parser runs a program, as a P4 parser compiles to: rows matched, in each
of its steps, against the state it is in and four bytes of the header it is
at, which put fields in the flow table's key. From reset it has the one that
the driver's rules are for. Commands on the controlq write another and swap
it in between two frames ([`model/switch/wire/`](model/switch/wire) has
their layout). It sees a frame's first 64 bytes, and fills a key of `KEY_BYTES`: 32,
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
edits ([`model/switch/edit.rs`](model/switch/edit.rs)), each up to 4 runs of bytes and
24 bytes of data, which entries that rewrite alike share. It makes up IPv4's
checksum for what it writes, but not UDP's or TCP's, so NAT is not to be had
yet. No header is added or taken off, and the egress is to do nothing.

The driver's own rules, Open vSwitch's, are for the program from reset, so it
has either them or a P4 program, and its next probe puts the first back.

## Its exact table

The exact table, of connections or a P4 program's entries, is in the memory of
the DPU's OS, or else in the chip, which has room for `CONNS`. The driver
allocates it as it loads, `table_entries` of 64 bytes each: 65,536 unless told
otherwise, up to 16,777,216 if there is as much memory in one piece, half as
many until there is, or 0 for the chip's own alone.

A frame that is looked up there waits while the chip reads its entry's set over
the link, and then goes on through the switch
([`model/switch/memory.rs`](model/switch/memory.rs)). Those of the same set wait
with it, in order, and other frames go ahead. The model caches no entry, so
register `LOST`, of frames that found no place to wait, is always 0. A set of
the table takes four entries, and an entry past them is refused.

## Its size

`[chip.params]` of [`ohm.toml`](ohm.toml) has the chip small, for simulation.
`[chip.config.400g]` has the tables and queues of a DPU with a 400 Gb/s uplink,
and `ohm --config 400g` checks, tests or runs that:

| | Small | 400g |
| --- | --- | --- |
| Rules | 16 | 64 |
| Entries of the exact table in the chip, one a connection's direction | 1,024 | 32,768 |
| Bytes of a match there | 16 | 40 |
| Edits of a frame's headers | 64 | 1,024 |
| Frames a queue holds | 8 | 32 |
| Parser's rows, and its steps | 32, 4 | 32, 4 |
| Bytes of a frame's key | 32 | 64 |
| Descriptors a virtqueue has | 128 | 256 |

The driver reads the tables' sizes from the chip.

The RTL that the chip was before is at the tag `rtl-final`.

## License

[MIT](LICENSE); the driver is GPL-2.0 or MIT.

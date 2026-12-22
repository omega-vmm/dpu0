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

A lab needs `/dev/kvm` and Docker.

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
connections conntrack has established in the connection table, and frames
that match are forwarded, replicated, dropped and counted in hardware.

| | |
| --- | --- |
| [`rtl/dpu0_esw.sv`](rtl/dpu0_esw.sv) | The eSwitch: packet buffer, classifier and queues |
| [`rtl/dpu0_table.sv`](rtl/dpu0_table.sv) | The flow table, ternary |
| [`rtl/dpu0_classify.sv`](rtl/dpu0_classify.sv) | The classifier, a pipeline of a frame a cycle |
| [`rtl/dpu0_ct.sv`](rtl/dpu0_ct.sv) | The connection table, 4,096 connections in RAM |
| [`rtl/dpu0_counters.sv`](rtl/dpu0_counters.sv) | The rules' and connections' counters |
| [`rtl/dpu0_ctrl.sv`](rtl/dpu0_ctrl.sv) | The controlq, and its commands |
| [`driver/flower.c`](driver/flower.c) | tc flower and conntrack offload |
| [`tests/`](tests) | The RTL's tests, in Rust |
| [`guest/dpu0-e2e`](guest/dpu0-e2e) | The lab's check, of Open vSwitch's offload from both sides |

Each file's design notes are in its header comment.

## License

[MIT](LICENSE); the driver is GPL-2.0 or MIT.

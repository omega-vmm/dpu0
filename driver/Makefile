top := $(abspath $(CURDIR)/../..)
KVER := $(shell . $(top)/versions.env && echo $$KVER)

KDIR ?= $(top)/build/kernel/$(KVER)/build
CC := x86_64-linux-gnu-gcc-13

modules compile_commands.json: gen/dpu0_ecpf_regs.h
	$(MAKE) -C $(KDIR) M=$(CURDIR) CC=$(CC) $@

gen/dpu0_ecpf_regs.h: $(top)/chips/dpu0/ecpf.rdl $(top)/ip/virtio_pci/virtio_pci.rdl
	mkdir -p gen
	uv run --project $(top) --quiet peakrdl c-header --linux-kernel -I $(top)/ip/virtio_pci $< -o $@

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) CC=$(CC) $@
	rm -rf gen

.PHONY: modules clean compile_commands.json

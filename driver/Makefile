top := $(abspath $(CURDIR)/../..)
KVER := $(shell . $(top)/versions.env && echo $$KVER)

KDIR ?= $(top)/build/kernel/$(KVER)/build
CC := x86_64-linux-gnu-gcc-13

modules compile_commands.json clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) CC=$(CC) $@

.PHONY: modules clean compile_commands.json

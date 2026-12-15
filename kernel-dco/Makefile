# SPDX-License-Identifier: GPL-2.0-or-later
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all clean dist
all:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" modules

clean:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean

# 仅打包编译输入，保留 wire.rs 引用共享源码时使用的目录结构。
dist:
	test -n "$(ARCHIVE)" && test -n "$(SOURCE_DATE_EPOCH)"
	@cd "$(CURDIR)/.." && LC_ALL=C tar --format=ustar --owner=0 --group=0 \
		--mode=0644 --mtime="@$(SOURCE_DATE_EPOCH)" -cf "$(abspath $(ARCHIVE))" kernel-dco/LICENSE \
		kernel-dco/Kbuild kernel-dco/Makefile kernel-dco/src/main.c kernel-dco/src/wire.rs \
		$(foreach unit,datapath device endpoint fragment lease netlink offload socket,kernel-dco/src/$(unit).c kernel-dco/src/$(unit).h) \
		crates/bee-dataplane/src/data.rs crates/bee-dataplane/src/replay.rs

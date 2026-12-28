# SPDX-License-Identifier: GPL-2.0-or-later
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all clean dist
all:
	@set -eu; \
	config="$(KDIR)/include/config/auto.conf"; \
	expected=$$(sed -n 's/^CONFIG_RUSTC_VERSION_TEXT=//p' "$$config"); \
	compiler="$${RUSTC:-rustc}"; \
	if [ -z "$${RUSTC:-}" ] && command -v rustup >/dev/null && [ "$$(command -v rustc)" -ef "$$(command -v rustup)" ]; then \
		version=$$(printf '%s\n' "$$expected" | awk '$$1 == "rustc" {print $$2}'); \
		compiler=$$(rustup which --toolchain "$${version:-stable}" rustc 2>/dev/null || rustup which --toolchain stable rustc); \
	fi; \
	actual=$$("$$compiler" --version); \
	if [ -n "$$expected" ] && [ "$$actual" != "$$expected" ]; then \
		printf 'bee_dco: 内核要求 %s，当前为 %s。请用 RUSTC 指定匹配的编译器。\n' "$$expected" "$$actual" >&2; exit 1; \
	fi; \
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" RUSTC="$$compiler" HOSTRUSTC="$${HOSTRUSTC:-$$compiler}" modules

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

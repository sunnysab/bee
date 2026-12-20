/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_OFFLOAD_H
#define BEE_DCO_OFFLOAD_H

#include <linux/types.h>

struct bee_offload;
struct sk_buff;

struct bee_binding {
	struct bee_offload __rcu *offload;
	u32 serial;
};

struct bee_window {
	__be16 incoming;
	__be64 highest, words[32];
} __packed;

struct bee_offload *bee_offload_create(u32 serial, bool endpoint, bool ipv6,
				       struct bee_offload *old,
				       const struct bee_window *windows, unsigned int count);
unsigned int bee_offload_window_bytes(const struct bee_offload *offload);
void bee_offload_export(const struct bee_offload *offload, struct bee_window *windows);
int bee_offload_replace(struct bee_offload *old, struct bee_offload *next, u32 seconds);
int bee_offload_start(struct bee_offload *offload, unsigned int slot, u32 seconds);
bool bee_offload_conflicts(const struct bee_offload *a, const struct bee_offload *b);
void bee_offload_xmit(const struct bee_binding *bindings, struct sk_buff *skb);
void bee_offload_free(struct bee_offload *offload, bool installed);
bool bee_offload_active(const struct bee_offload *offload);
int bee_offload_receive(const struct bee_binding *bindings, struct sk_buff *skb);

#endif

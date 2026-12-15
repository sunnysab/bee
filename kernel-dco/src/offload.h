// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef BEE_DCO_OFFLOAD_H
#define BEE_DCO_OFFLOAD_H

#include <linux/types.h>

struct bee_offload;
struct sk_buff;

struct bee_offload *bee_offload_create(u32 serial, bool endpoint, struct bee_offload *old);
int bee_offload_replace(struct bee_offload *old, struct bee_offload *next, u32 seconds);
void bee_offload_start(struct bee_offload *offload, u32 seconds);
void bee_endpoint_xmit(struct bee_offload *offload, struct sk_buff *skb);
void bee_offload_free(struct bee_offload *offload, bool installed);
bool bee_offload_active(const struct bee_offload *offload);
int bee_offload_receive(struct bee_offload *offload, struct sk_buff *skb);

#endif

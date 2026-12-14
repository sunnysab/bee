// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef BEE_DCO_ENDPOINT_H
#define BEE_DCO_ENDPOINT_H

#include <linux/types.h>

#define BEE_HOP_TAG 16
#define BEE_HEADER 12

struct sk_buff;
struct bee_endpoint;

struct bee_endpoint_record {
	__be32 local, remote;
	u8 initiator[32], responder[32], epoch[16];
	u8 direction, ttl;
	u8 rx[32], tx[32];
	u8 tx_path[16], tx_generation[4];
} __packed;

struct bee_endpoint *bee_endpoint_create(const struct bee_endpoint_record *record, const u8 *scope);
bool bee_endpoint_active(const struct bee_endpoint *endpoint);
bool bee_endpoint_open(struct bee_endpoint *endpoint, struct sk_buff *skb, u64 counter);
bool bee_endpoint_commit(struct bee_endpoint *endpoint, u64 counter);
bool bee_endpoint_seal(struct bee_endpoint *endpoint, struct sk_buff *skb, u16 label, u16 budget);

#endif

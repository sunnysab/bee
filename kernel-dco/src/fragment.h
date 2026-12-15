/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_FRAGMENT_H
#define BEE_DCO_FRAGMENT_H

#include <linux/spinlock.h>
#include <linux/timer.h>

#define BEE_FRAGMENT_HEADER 12
#define BEE_MAX_FRAGMENTS 64

struct bee_group;
struct sk_buff;

/* 单对端会话固定了作用域、来源和 Epoch，只需按 FragmentID 区分。 */
struct bee_reassembly {
	spinlock_t lock;
	struct timer_list timer;
	struct bee_group *groups[8];
};

void bee_reassembly_init(struct bee_reassembly *state);
void bee_reassembly_destroy(struct bee_reassembly *state);
struct sk_buff *bee_reassemble(struct bee_reassembly *state, struct sk_buff *skb);

#endif

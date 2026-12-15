// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/ip.h>
#include <linux/sizes.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

#include "fragment.h"

struct bee_group {
	struct sk_buff *packet;
	u64 id;
	unsigned long expires;
	unsigned int received, count;
	struct {
		u16 start, end;
	} ranges[BEE_MAX_FRAGMENTS];
};

static void bee_group_drop(struct bee_group **slot)
{
	if (*slot) {
		kfree_skb((*slot)->packet);
		kfree(*slot);
		*slot = NULL;
	}
}

static void bee_expire_groups(struct bee_reassembly *state, unsigned long now)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(state->groups); i++) {
		struct bee_group *group = state->groups[i];

		if (!group)
			continue;
		if (time_after_eq(now, group->expires))
			bee_group_drop(&state->groups[i]);
		else
			timer_reduce(&state->timer, group->expires);
	}
}

static void bee_group_timeout(struct timer_list *timer)
{
	struct bee_reassembly *state = timer_container_of(state, timer, timer);

	spin_lock(&state->lock);
	bee_expire_groups(state, jiffies);
	spin_unlock(&state->lock);
}

void bee_reassembly_init(struct bee_reassembly *state)
{
	spin_lock_init(&state->lock);
	timer_setup(&state->timer, bee_group_timeout, 0);
}

void bee_reassembly_destroy(struct bee_reassembly *state)
{
	unsigned int i;

	timer_shutdown_sync(&state->timer);
	for (i = 0; i < ARRAY_SIZE(state->groups); i++)
		bee_group_drop(&state->groups[i]);
}

static struct bee_group **bee_group_get(struct bee_reassembly *state, u64 id, u16 total)
{
	struct bee_group **empty = NULL, **oldest = NULL;
	struct bee_group *group;
	unsigned int reserved = 0, i;
	unsigned long now = jiffies;

	bee_expire_groups(state, now);
	for (i = 0; i < ARRAY_SIZE(state->groups); i++) {
		struct bee_group **slot = &state->groups[i];

		if (!*slot) {
			empty = slot;
			continue;
		}
		if ((*slot)->id == id)
			return slot;
		reserved += (*slot)->packet->len;
		if ((*slot)->id < id && (!oldest || (*slot)->id < (*oldest)->id))
			oldest = slot;
	}
	if (!empty) {
		if (!oldest)
			return NULL;
		reserved -= (*oldest)->packet->len;
		empty = oldest;
	}
	if (reserved + total > SZ_64K)
		return NULL;
	group = kzalloc_obj(*group, GFP_ATOMIC);
	if (!group)
		return NULL;
	group->packet = alloc_skb(total, GFP_ATOMIC);
	if (!group->packet) {
		kfree(group);
		return NULL;
	}
	skb_put(group->packet, total);
	group->id = id;
	group->expires = now + 5 * HZ;
	timer_reduce(&state->timer, group->expires);
	bee_group_drop(empty);
	*empty = group;
	return empty;
}

static bool bee_chunk_equal(const struct sk_buff *skb, const u8 *known, unsigned int len)
{
	u8 buffer[128];
	unsigned int offset = 0;

	while (offset < len) {
		unsigned int size = min_t(unsigned int, sizeof(buffer), len - offset);
		const u8 *bytes = skb_header_pointer(skb, BEE_FRAGMENT_HEADER + offset,
						     size, buffer);

		if (!bytes || memcmp(bytes, known + offset, size))
			return false;
		offset += size;
	}
	return true;
}

/* 调用前已验证逐跳、端到端认证和两个重放窗口。 */
struct sk_buff *bee_reassemble(struct bee_reassembly *state, struct sk_buff *skb)
{
	struct sk_buff *result = ERR_PTR(-EINVAL);
	struct bee_group **slot, *group;
	unsigned int start, end, len, i;
	u8 buffer[BEE_FRAGMENT_HEADER];
	const u8 *header;
	u16 total;
	u64 id;

	header = skb_header_pointer(skb, 0, sizeof(buffer), buffer);
	if (!header || skb->len <= BEE_FRAGMENT_HEADER)
		return result;
	id = get_unaligned_be64(header);
	total = get_unaligned_be16(header + 8);
	start = get_unaligned_be16(header + 10);
	len = skb->len - BEE_FRAGMENT_HEADER;
	end = start + len;
	if (total < sizeof(struct iphdr) || end > total)
		return result;

	spin_lock(&state->lock);
	slot = bee_group_get(state, id, total);
	if (!slot)
		goto out;
	group = *slot;
	if (group->packet->len != total)
		goto discard;
	for (i = 0; i < group->count; i++) {
		if (start >= group->ranges[i].end || end <= group->ranges[i].start)
			continue;
		if (start == group->ranges[i].start && end == group->ranges[i].end &&
		    bee_chunk_equal(skb, group->packet->data + start, len)) {
			result = NULL;
			goto out;
		}
		goto discard;
	}
	if (group->count == BEE_MAX_FRAGMENTS)
		goto discard;
	if (skb_copy_bits(skb, BEE_FRAGMENT_HEADER, group->packet->data + start, len))
		goto discard;
	group->ranges[group->count].start = start;
	group->ranges[group->count++].end = end;
	group->received += len;
	/* 各区间互斥且在声明范围内，字节数相等即覆盖完整包。 */
	if (group->received != total) {
		result = NULL;
		goto out;
	}
	result = group->packet;
	group->packet = NULL;
discard:
	bee_group_drop(slot);
out:
	spin_unlock(&state->lock);
	return result;
}

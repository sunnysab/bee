// SPDX-License-Identifier: GPL-2.0-or-later
#include <crypto/chacha20poly1305.h>
#include <crypto/utils.h>
#include <linux/ip.h>
#include <linux/key.h>
#include <linux/mm.h>
#include <linux/netdevice.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <net/ipv6.h>

#include "endpoint.h"
#include "fragment.h"

#define BEE_FRAGMENT_ENABLED BIT(0)
#define BEE_TAIL (CHACHA20POLY1305_AUTHTAG_SIZE + BEE_HOP_TAG)

#define BEE_AAD_LEN 127
#define BEE_REKEY_PACKETS (1ULL << 32)

extern void bee_data_aad(u8 *out, u8 prefix, const u8 *scope, const u8 *initiator,
			 const u8 *responder, u8 direction, const u8 *epoch);
extern bool bee_encode_header(u8 *out, u8 prefix, u8 ttl, u16 label, u64 counter);
extern bool bee_session_commit(u64 *highest, u64 *words, u64 counter);

struct bee_endpoint {
	refcount_t refs;
	struct key *key;
	spinlock_t replay_lock;
	struct bee_endpoint_record session;
	u8 tx_aad[2][BEE_AAD_LEN], rx_aad[2][BEE_AAD_LEN];
	struct bee_reassembly reassembly;
	bool ipv6;
	unsigned long expires;
	atomic64_t next;
	u64 highest, words[64];
};

static bool bee_inner_v4_valid(__be32 address)
{
	return address && !ipv4_is_multicast(address) && !ipv4_is_lbcast(address);
}

static bool bee_inner_v6_valid(const struct in6_addr *address)
{
	return IS_ENABLED(CONFIG_IPV6) && !ipv6_addr_any(address) &&
	       !ipv6_addr_is_multicast(address) && !ipv6_addr_v4mapped(address);
}

struct bee_endpoint *bee_endpoint_create(const struct bee_endpoint_record *record, const u8 *scope,
					 struct key *key)
{
	struct bee_endpoint *endpoint;
	struct in6_addr local6, remote6;
	bool ipv4 = record->local || record->remote;
	bool ipv6;
	unsigned int i;

	memcpy(&local6, record->local6, sizeof(local6));
	memcpy(&remote6, record->remote6, sizeof(remote6));
	ipv6 = !ipv6_addr_any(&local6) || !ipv6_addr_any(&remote6);
	if ((record->flags & ~BEE_FRAGMENT_ENABLED) ||
	    (!ipv4 && !ipv6) ||
	    (ipv4 && (!bee_inner_v4_valid(record->local) || !bee_inner_v4_valid(record->remote) ||
		      record->local == record->remote)) ||
	    (ipv6 && (!bee_inner_v6_valid(&local6) || !bee_inner_v6_valid(&remote6) ||
		      ipv6_addr_equal(&local6, &remote6))) ||
	    record->direction > 1 || !record->ttl ||
	    !memchr_inv(record->tx_path, 0, 16) || !get_unaligned_be32(record->tx_generation) ||
	    !memcmp(record->initiator, record->responder, 32) ||
	    !crypto_memneq(record->tx, record->rx, 32))
		return ERR_PTR(-EINVAL);
	endpoint = kzalloc_obj(*endpoint);
	if (!endpoint)
		return ERR_PTR(-ENOMEM);
	refcount_set(&endpoint->refs, 1);
	endpoint->key = key;
	spin_lock_init(&endpoint->replay_lock);
	endpoint->session = *record;
	endpoint->expires = jiffies + 3600 * HZ;
	atomic64_set(&endpoint->next, 0);
	endpoint->ipv6 = ipv6;
	bee_reassembly_init(&endpoint->reassembly);
	for (i = 0; i < ARRAY_SIZE(endpoint->tx_aad); i++) {
		u8 prefix = i ? BEE_FRAGMENT : BEE_DATA;

		bee_data_aad(endpoint->tx_aad[i], prefix, scope, record->initiator,
			     record->responder, record->direction, record->epoch);
		bee_data_aad(endpoint->rx_aad[i], prefix, scope, record->initiator,
			     record->responder, 1 - record->direction, record->epoch);
	}
	return endpoint;
}

bool bee_endpoint_get(struct bee_endpoint *endpoint, const u8 *epoch)
{
	if (memcmp(endpoint->session.epoch, epoch, sizeof(endpoint->session.epoch)))
		return false;
	refcount_inc(&endpoint->refs);
	return true;
}

void bee_endpoint_put(struct bee_endpoint *endpoint, bool installed)
{
	if (endpoint && refcount_dec_and_test(&endpoint->refs)) {
		if (installed)
			key_revoke(endpoint->key);
		key_put(endpoint->key);
		bee_reassembly_destroy(&endpoint->reassembly);
		kfree_sensitive(endpoint);
	}
}

bool bee_endpoint_active(const struct bee_endpoint *endpoint)
{
	return !key_validate(endpoint->key) && time_before(jiffies, READ_ONCE(endpoint->expires));
}

static __be16 bee_inner_ip(const struct bee_endpoint *endpoint, const struct sk_buff *skb,
			   bool send)
{
	const struct bee_endpoint_record *record = &endpoint->session;
	struct iphdr buffer;
	const struct iphdr *ip = skb_header_pointer(skb, 0, sizeof(buffer), &buffer);

	if (!ip || skb->len > U16_MAX)
		return 0;
	if (ip->version == 4 && record->local && ip->ihl >= 5 && ip->ihl * 4 <= skb->len &&
	    ntohs(ip->tot_len) == skb->len &&
	    ip->saddr == (send ? record->local : record->remote) &&
	    ip->daddr == (send ? record->remote : record->local))
		return htons(ETH_P_IP);
	if (ip->version == 6 && endpoint->ipv6) {
		struct ipv6hdr buffer6;
		const struct ipv6hdr *ip6 = skb_header_pointer(skb, 0, sizeof(buffer6), &buffer6);

		if (ip6 && sizeof(*ip6) + ntohs(ip6->payload_len) == skb->len &&
		    !memcmp(&ip6->saddr, send ? record->local6 : record->remote6, 16) &&
		    !memcmp(&ip6->daddr, send ? record->remote6 : record->local6, 16))
			return htons(ETH_P_IPV6);
	}
	return 0;
}

bool bee_endpoint_conflicts(const struct bee_endpoint *a, const struct bee_endpoint *b)
{
	const struct bee_endpoint_record *x = &a->session, *y = &b->session;

	return a->key == b->key || (x->remote && x->remote == y->remote) ||
	       (a->ipv6 && b->ipv6 && !memcmp(x->remote6, y->remote6, 16)) ||
	       !memcmp(x->epoch, y->epoch, 16) ||
	       !crypto_memneq(x->rx, y->rx, 32) || !crypto_memneq(x->tx, y->tx, 32) ||
	       !crypto_memneq(x->rx, y->tx, 32) || !crypto_memneq(x->tx, y->rx, 32);
}

bool bee_endpoint_matches(const struct bee_endpoint *endpoint, const struct sk_buff *skb)
{
	return skb->protocol && skb->protocol == bee_inner_ip(endpoint, skb, true);
}

static bool bee_crypt(struct bee_endpoint *endpoint, struct sk_buff *skb, u64 counter,
		      bool seal, bool fragment)
{
	struct scatterlist segments[MAX_SKB_FRAGS + 2];
	unsigned int len = skb->len - BEE_HEADER - BEE_HOP_TAG;

	sg_init_table(segments, ARRAY_SIZE(segments));
	if (skb_to_sgvec(skb, segments, BEE_HEADER, len) <= 0)
		return false;
	if (seal)
		return chacha20poly1305_encrypt_sg_inplace(segments, len - CHACHA20POLY1305_AUTHTAG_SIZE,
			endpoint->tx_aad[fragment], BEE_AAD_LEN, counter, endpoint->session.tx);
	return chacha20poly1305_decrypt_sg_inplace(segments, len, endpoint->rx_aad[fragment],
		BEE_AAD_LEN, counter, endpoint->session.rx);
}

bool bee_endpoint_open(struct bee_endpoint *endpoint, struct sk_buff *skb, u64 counter, bool fragment)
{
	if (counter >= BEE_REKEY_PACKETS || skb->len <= BEE_HEADER + BEE_TAIL ||
	    (fragment && !(endpoint->session.flags & BEE_FRAGMENT_ENABLED)) ||
	    !bee_crypt(endpoint, skb, counter, false, fragment) ||
	    !pskb_may_pull(skb, BEE_HEADER) || pskb_trim(skb, skb->len - BEE_TAIL))
		return false;
	skb_pull(skb, BEE_HEADER);
	return true;
}

/* 消费输入帧。缺片返回 NULL，完整包的协议由授权地址对决定。 */
struct sk_buff *bee_endpoint_receive(struct bee_endpoint *endpoint, struct sk_buff *skb,
				     bool fragment)
{
	if (fragment) {
		struct sk_buff *packet = bee_reassemble(&endpoint->reassembly, skb);

		consume_skb(skb);
		if (IS_ERR_OR_NULL(packet))
			return packet;
		skb = packet;
	}
	skb->protocol = bee_inner_ip(endpoint, skb, false);
	if (!skb->protocol) {
		kfree_skb(skb);
		return ERR_PTR(-EINVAL);
	}
	return skb;
}

bool bee_endpoint_commit(struct bee_endpoint *endpoint, u64 counter)
{
	bool accepted;

	spin_lock(&endpoint->replay_lock);
	accepted = bee_session_commit(&endpoint->highest, endpoint->words, counter);
	spin_unlock(&endpoint->replay_lock);
	return accepted;
}

static bool bee_can_append_frag(struct sk_buff *skb)
{
	const struct skb_shared_info *info = skb_shinfo(skb);
	unsigned int i;

	if (!info->nr_frags || info->nr_frags >= MAX_SKB_FRAGS || skb_cloned(skb) ||
	    skb_has_frag_list(skb) || skb_has_shared_frag(skb) || skb_zcopy(skb))
		return false;
	/* page_pool 单独跟踪分片引用，不能用 page_count 判断独占。 */
#ifdef CONFIG_PAGE_POOL
	if (skb->pp_recycle)
		return false;
#endif
	for (i = 0; i < info->nr_frags; i++)
		if (page_count(skb_frag_page(&info->frags[i])) != 1)
			return false;
	return true;
}

static bool bee_reserve_tags(struct sk_buff *skb, unsigned int tail)
{
	struct sk_buff *trailer;
	void *tags;

	if (bee_can_append_frag(skb)) {
		struct page *page;

		if (skb_cow_head(skb, BEE_HEADER))
			return false;
		tags = netdev_alloc_frag(tail);
		if (!tags)
			return false;
		page = virt_to_head_page(tags);
		skb_fill_page_desc(skb, skb_shinfo(skb)->nr_frags, page,
				   tags - page_address(page), tail);
		skb->data_len += tail;
		skb->len += tail;
	} else {
		/* frag_list 的段数不受 MAX_SKB_FRAGS 限制。 */
		if ((skb_has_frag_list(skb) && skb_linearize_cow(skb)) ||
		    skb_cow_data(skb, tail, &trailer) < 0 || skb_cow_head(skb, BEE_HEADER))
			return false;
		tags = pskb_put(skb, trailer, tail);
	}
	memset(tags, 0, tail);
	skb_push(skb, BEE_HEADER);
	return true;
}

static bool bee_reserve_counters(struct bee_endpoint *endpoint, unsigned int count, u64 *first)
{
	s64 next = atomic64_read(&endpoint->next);

	do {
		if (next > BEE_REKEY_PACKETS - count) {
			/* 不能为整包预留连续序号时终止授权，续约方必须协商新会话。 */
			WRITE_ONCE(endpoint->expires, jiffies);
			return false;
		}
	} while (!atomic64_try_cmpxchg(&endpoint->next, &next, next + count));
	*first = next;
	return true;
}

static bool bee_seal_fragments(struct bee_endpoint *endpoint, const struct sk_buff *skb,
			       u16 label, u8 ttl, unsigned int chunk, struct sk_buff_head *frames)
{
	unsigned int count = DIV_ROUND_UP(skb->len, chunk);
	unsigned int offset = 0, i;
	u64 first;

	if (!(endpoint->session.flags & BEE_FRAGMENT_ENABLED) || count > BEE_MAX_FRAGMENTS ||
	    !bee_reserve_counters(endpoint, count, &first))
		return false;
	for (i = 0; i < count; i++) {
		unsigned int len = min(chunk, skb->len - offset);
		unsigned int headroom = LL_MAX_HEADER + sizeof(struct ipv6hdr) + sizeof(struct udphdr);
		struct sk_buff *frame;
		u8 *header;

		frame = alloc_skb(headroom + BEE_HEADER + BEE_FRAGMENT_HEADER + len + BEE_TAIL,
				  GFP_ATOMIC);
		if (!frame)
			return false;
		skb_reserve(frame, headroom);
		__skb_queue_tail(frames, frame);
		skb_put(frame, BEE_HEADER);
		header = skb_put(frame, BEE_FRAGMENT_HEADER);
		put_unaligned_be64(first, header);
		put_unaligned_be16(skb->len, header + 8);
		put_unaligned_be16(offset, header + 10);
		if (skb_copy_bits(skb, offset, skb_put(frame, len), len))
			return false;
		skb_put_zero(frame, BEE_TAIL);
		if (!bee_encode_header(frame->data, BEE_FRAGMENT, ttl, label, first + i) ||
		    !bee_crypt(endpoint, frame, first + i, true, true))
			return false;
		offset += len;
	}
	return true;
}

/* 成功时原包由帧队列接管或已拆分释放，失败时调用方释放原包及已生成的帧。 */
bool bee_endpoint_seal(struct bee_endpoint *endpoint, struct sk_buff *skb, u16 label, u16 budget,
		       u8 ttl, struct sk_buff_head *frames)
{
	u64 counter;

	if (skb_is_gso(skb) || skb_shared(skb) || !skb_frags_readable(skb) ||
	    (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb)))
		return false;
	/* 路径安装时已验证预算至少为 1200 字节。 */
	if (skb->len + BEE_HEADER + BEE_TAIL > budget) {
		if (!bee_seal_fragments(endpoint, skb, label, ttl,
					budget - BEE_HEADER - BEE_TAIL - BEE_FRAGMENT_HEADER,
					frames))
			return false;
		consume_skb(skb);
		return true;
	}
	if (!bee_reserve_tags(skb, BEE_TAIL) || !bee_reserve_counters(endpoint, 1, &counter) ||
	    !bee_encode_header(skb->data, BEE_DATA, ttl, label, counter))
		return false;
	skb->ip_summed = CHECKSUM_NONE;
	if (!bee_crypt(endpoint, skb, counter, true, false))
		return false;
	__skb_queue_tail(frames, skb);
	return true;
}

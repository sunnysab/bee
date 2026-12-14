// SPDX-License-Identifier: GPL-2.0-or-later
#include <crypto/chacha20poly1305.h>
#include <crypto/utils.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

#include "endpoint.h"

#define BEE_AAD_LEN 127
#define BEE_REKEY_PACKETS (1ULL << 32)

extern void bee_data_aad(u8 *out, const u8 *scope, const u8 *initiator,
			 const u8 *responder, u8 direction, const u8 *epoch);
extern bool bee_encode_header(u8 *out, u8 ttl, u16 label, u64 counter);
extern bool bee_session_commit(u64 *highest, u64 *words, u64 counter);

struct bee_endpoint {
	struct bee_endpoint_record session;
	u8 tx_aad[BEE_AAD_LEN], rx_aad[BEE_AAD_LEN];
	unsigned long expires;
	atomic64_t next;
	u64 highest, words[64];
};

struct bee_endpoint *bee_endpoint_create(const struct bee_endpoint_record *record, const u8 *scope)
{
	struct bee_endpoint *endpoint;

	if (!record->local || !record->remote || record->local == record->remote ||
	    record->direction > 1 || !record->ttl ||
	    !memchr_inv(record->tx_path, 0, 16) || !get_unaligned_be32(record->tx_generation) ||
	    !memcmp(record->initiator, record->responder, 32) ||
	    !crypto_memneq(record->tx, record->rx, 32))
		return ERR_PTR(-EINVAL);
	endpoint = kzalloc_obj(*endpoint);
	if (!endpoint)
		return ERR_PTR(-ENOMEM);
	endpoint->session = *record;
	endpoint->expires = jiffies + 3600 * HZ;
	atomic64_set(&endpoint->next, 0);
	bee_data_aad(endpoint->tx_aad, scope, record->initiator, record->responder,
		     record->direction, record->epoch);
	bee_data_aad(endpoint->rx_aad, scope, record->initiator, record->responder,
		     1 - record->direction, record->epoch);
	return endpoint;
}

bool bee_endpoint_active(const struct bee_endpoint *endpoint)
{
	return time_before(jiffies, endpoint->expires);
}

static bool bee_inner_ip(struct sk_buff *skb, __be32 source, __be32 target)
{
	struct iphdr buffer, *ip = skb_header_pointer(skb, 0, sizeof(buffer), &buffer);

	return ip && ip->version == 4 && ip->ihl >= 5 && ip->ihl * 4 <= skb->len &&
	       ntohs(ip->tot_len) == skb->len && ip->saddr == source && ip->daddr == target;
}

static bool bee_crypt(struct bee_endpoint *endpoint, struct sk_buff *skb, u64 counter, bool seal)
{
	struct scatterlist segments[MAX_SKB_FRAGS + 2];
	unsigned int len = skb->len - BEE_HEADER - BEE_HOP_TAG;

	sg_init_table(segments, ARRAY_SIZE(segments));
	if (skb_to_sgvec(skb, segments, BEE_HEADER, len) <= 0)
		return false;
	if (seal)
		return chacha20poly1305_encrypt_sg_inplace(segments, len - CHACHA20POLY1305_AUTHTAG_SIZE,
			endpoint->tx_aad, BEE_AAD_LEN, counter, endpoint->session.tx);
	return chacha20poly1305_decrypt_sg_inplace(segments, len, endpoint->rx_aad,
		BEE_AAD_LEN, counter, endpoint->session.rx);
}

bool bee_endpoint_open(struct bee_endpoint *endpoint, struct sk_buff *skb, u64 counter)
{
	unsigned int overhead = BEE_HEADER + CHACHA20POLY1305_AUTHTAG_SIZE + BEE_HOP_TAG;

	if (counter >= BEE_REKEY_PACKETS || skb->len < overhead + sizeof(struct iphdr) ||
	    !bee_crypt(endpoint, skb, counter, false) ||
	    !pskb_may_pull(skb, BEE_HEADER + sizeof(struct iphdr)) ||
	    pskb_trim(skb, skb->len - CHACHA20POLY1305_AUTHTAG_SIZE - BEE_HOP_TAG))
		return false;
	skb_pull(skb, BEE_HEADER);
	return bee_inner_ip(skb, endpoint->session.remote, endpoint->session.local);
}

bool bee_endpoint_commit(struct bee_endpoint *endpoint, u64 counter)
{
	return bee_session_commit(&endpoint->highest, endpoint->words, counter);
}

static bool bee_reserve_tags(struct sk_buff *skb, unsigned int tail)
{
	struct sk_buff *trailer;
	unsigned int len = skb->len, offset = 0;
	u8 chunk[256];

	if (!skb_is_nonlinear(skb) || skb_cloned(skb) || skb_has_shared_frag(skb) ||
	    skb_has_frag_list(skb)) {
		if (skb_cow_data(skb, tail, &trailer) < 0 || skb_cow_head(skb, BEE_HEADER))
			return false;
		memset(pskb_put(skb, trailer, tail), 0, tail);
		skb_push(skb, BEE_HEADER);
		return true;
	}
	if (skb_cow_head(skb, BEE_HEADER + tail))
		return false;
	skb_push(skb, BEE_HEADER + tail);
	while (offset < len) {
		unsigned int size = min_t(unsigned int, sizeof(chunk), len - offset);

		if (skb_copy_bits(skb, BEE_HEADER + tail + offset, chunk, size) ||
		    skb_store_bits(skb, BEE_HEADER + offset, chunk, size))
			return false;
		offset += size;
	}
	return true;
}

bool bee_endpoint_seal(struct bee_endpoint *endpoint, struct sk_buff *skb, u16 label, u16 budget)
{
	const unsigned int tail = CHACHA20POLY1305_AUTHTAG_SIZE + BEE_HOP_TAG;
	u64 counter;

	if (skb->protocol != htons(ETH_P_IP) || skb_is_gso(skb) || skb_shared(skb) ||
	    skb->len > budget - BEE_HEADER - tail ||
	    !bee_inner_ip(skb, endpoint->session.local, endpoint->session.remote) ||
	    (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb)) ||
	    !bee_reserve_tags(skb, tail))
		return false;
	counter = atomic64_fetch_add_unless(&endpoint->next, 1, BEE_REKEY_PACKETS);
	if (counter == BEE_REKEY_PACKETS)
		return false;
	if (!bee_encode_header(skb->data, endpoint->session.ttl, label, counter))
		return false;
	skb->ip_summed = CHECKSUM_NONE;
	return bee_crypt(endpoint, skb, counter, true);
}

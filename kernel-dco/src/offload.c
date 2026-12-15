// SPDX-License-Identifier: GPL-2.0-or-later
#include <crypto/sha2.h>
#include <crypto/utils.h>
#include <keys/user-type.h>
#include <linux/bsearch.h>
#include <linux/ip.h>
#include <linux/jhash.h>
#include <linux/key.h>
#include <linux/netfilter.h>
#include <linux/udp.h>
#include <linux/unaligned.h>
#include <net/sock.h>

#include "datapath.h"
#include "device.h"
#include "endpoint.h"
#include "lease.h"
#include "offload.h"
#include "socket.h"

extern u16 bee_data_label(const u8 *bytes, u32 len);
extern bool bee_replay_commit(u64 *highest, u64 *words, u64 counter);

struct bee_hop_path {
	__be16 source_port, target_port;
	__be16 incoming, outgoing, budget;
	u8 scope[32], path[16], generation[4];
	u8 rx_epoch[16], tx_epoch[16];
} __packed;

struct bee_hop_record {
	struct bee_hop_path path;
	u8 rx[32], tx[32];
} __packed;

#define BEE_MAX_PATHS 4

struct bee_egress {
	u8 path[16], generation[4], ttl;
} __packed;

struct bee_direction {
	refcount_t refs;
	union nf_inet_addr source, target;
	struct bee_hop_path path;
	struct bee_egress egress;
	struct hmac_sha256_key rx, tx;
	spinlock_t lock;
	u64 highest, words[32];
};

struct bee_offload {
	struct key *key;
	struct bee_endpoint *endpoint;
	unsigned int slot;
	bool ipv6;
	unsigned int count;
	struct bee_direction *directions[];
};

void bee_offload_free(struct bee_offload *offload, bool installed)
{
	if (offload) {
		unsigned int i;

		for (i = 0; i < offload->count; i++)
			if (refcount_dec_and_test(&offload->directions[i]->refs))
				kfree_sensitive(offload->directions[i]);
		if (installed && offload->key)
			key_revoke(offload->key);
		key_put(offload->key);
		bee_endpoint_put(offload->endpoint, installed);
		kfree_sensitive(offload);
	}
}

static int bee_compare_label(const void *key, const void *entry)
{
	const struct bee_direction *direction = *(struct bee_direction *const *)entry;

	return *(const u16 *)key - ntohs(direction->path.incoming);
}

static struct bee_direction *bee_find_label(struct bee_offload *offload, u16 label)
{
	struct bee_direction **slot = __inline_bsearch(&label, offload->directions, offload->count,
						      sizeof(*slot), bee_compare_label);

	return slot ? *slot : NULL;
}

static_assert(sizeof(struct bee_hop_record) + 2 * sizeof(__be32) == 166);
static_assert(sizeof(struct bee_hop_record) + 2 * sizeof(struct in6_addr) == 190);
static_assert(166 + sizeof(struct bee_endpoint_record) == 373);
static_assert(190 + sizeof(struct bee_endpoint_record) == 397);
static_assert(sizeof(struct bee_egress) == 21);
static_assert(sizeof(struct bee_window) == 266);

unsigned int bee_offload_window_bytes(const struct bee_offload *offload)
{
	return offload->count * sizeof(struct bee_window);
}

void bee_offload_export(const struct bee_offload *offload, struct bee_window *windows)
{
	unsigned int i, j;

	for (i = 0; i < offload->count; i++) {
		const struct bee_direction *direction = offload->directions[i];

		windows[i].incoming = direction->path.incoming;
		windows[i].highest = cpu_to_be64(direction->highest);
		for (j = 0; j < ARRAY_SIZE(direction->words); j++)
			windows[i].words[j] = cpu_to_be64(direction->words[j]);
	}
}

static bool bee_direction_conflicts(const struct bee_direction *x, const struct bee_direction *y)
{
	/* 出向标签由下一跳分配，只有发往同一地址和端口时才冲突。 */
	return x->path.incoming == y->path.incoming ||
	       (x->path.outgoing == y->path.outgoing && x->path.target_port == y->path.target_port &&
		!memcmp(&x->target, &y->target, sizeof(x->target)));
}

static bool bee_path_valid(const struct bee_offload *offload, const struct bee_direction *direction)
{
	const struct bee_egress *egress = &direction->egress;
	unsigned int i;

	if (!egress->ttl || !memchr_inv(egress->path, 0, 16) ||
	    !get_unaligned_be32(egress->generation))
		return false;
	for (i = 0; i < offload->count; i++) {
		const struct bee_direction *other = offload->directions[i];

		if (bee_direction_conflicts(direction, other) ||
		    !memcmp(egress->path, other->egress.path, 16))
			return false;
	}
	return true;
}

struct bee_offload *bee_offload_create(u32 serial, bool endpoint, bool ipv6,
				       struct bee_offload *old,
				       const struct bee_window *windows, unsigned int window_count)
{
	const unsigned int addr_len = ipv6 ? sizeof(struct in6_addr) : sizeof(__be32);
	const bool paths = old && endpoint;
	const unsigned int hop_len = 2 * addr_len + sizeof(struct bee_hop_record);
	const unsigned int stride = hop_len + (paths ? sizeof(struct bee_egress) : 0);
	const unsigned int offset = paths ? 16 : 0;
	const char *prefix;
	const struct user_key_payload *payload;
	const struct bee_endpoint_record *session = NULL;
	u16 previous = 0;
	unsigned int count, index;
	struct bee_offload *offload;
	struct key *key;
	key_ref_t ref;
	int err;

	if (paths)
		prefix = ipv6 ? "bee:paths6:" : "bee:paths:";
	else if (ipv6)
		prefix = endpoint ? "bee:endpoint6:" : old ? "bee:update6:" :
			 windows ? "bee:take6:" : "bee:relay6:";
	else
		prefix = endpoint ? "bee:endpoint:" : old ? "bee:update:" :
			 windows ? "bee:take:" : "bee:relay:";
	if ((old && (!!old->endpoint != endpoint || old->ipv6 != ipv6)) ||
	    (windows && (old || endpoint)))
		return ERR_PTR(-EINVAL);
	ref = lookup_user_key(serial, 0, KEY_NEED_WRITE);
	if (IS_ERR(ref))
		return ERR_CAST(ref);
	key = key_ref_to_ptr(ref);
	down_read(&key->sem);
	err = key_validate(key);
	if (err)
		goto fail;
	err = -EINVAL;
	if (key->type != &key_type_logon || !uid_eq(key->uid, current_fsuid()) ||
	    !str_has_prefix(key->description, prefix))
		goto fail;
	payload = user_key_payload_locked(key);
	if (!payload || !payload->datalen)
		goto fail;
	if (paths) {
		if (payload->datalen <= offset || (payload->datalen - offset) % stride)
			goto fail;
		count = (payload->datalen - offset) / stride;
		if (count > BEE_MAX_PATHS)
			goto fail;
	} else if (endpoint) {
		if (payload->datalen != stride + sizeof(struct bee_endpoint_record))
			goto fail;
		session = (const void *)(payload->data + stride);
		count = 1;
	} else {
		if (payload->datalen % stride)
			goto fail;
		count = payload->datalen / stride;
	}
	if (windows && count != window_count)
		goto fail;
	offload = kzalloc(struct_size(offload, directions, count), GFP_KERNEL);
	if (!offload) {
		err = -ENOMEM;
		goto fail;
	}
	offload->ipv6 = ipv6;
	offload->key = key;
	if (paths) {
		if (!bee_endpoint_get(old->endpoint, payload->data))
			goto fail_table;
		offload->endpoint = old->endpoint;
	}
	for (index = 0; index < count; index++) {
		const u8 *entry = payload->data + offset + index * stride;
		const struct bee_hop_record *record = (const void *)(entry + 2 * addr_len);
		const struct bee_hop_path *path = &record->path;
		union nf_inet_addr source = {}, target = {};
		struct bee_direction *direction;

		/* 记录按字节紧排，IPv6 地址可能未对齐。 */
		memcpy(&source, entry, addr_len);
		memcpy(&target, entry + addr_len, addr_len);
		if (ipv6 ? (!bee_valid_ipv6(&source.in6) || !bee_valid_ipv6(&target.in6)) :
			   (!source.ip || !target.ip))
			goto fail_table;
		if (!path->source_port || !path->target_port || !path->outgoing ||
		    ntohs(path->budget) < 1200 || ntohs(path->budget) > 1472 ||
		    !memchr_inv(path->path, 0, 16) || !get_unaligned_be32(path->generation) ||
		    (windows && windows[index].incoming != path->incoming) ||
		    previous >= ntohs(path->incoming))
			goto fail_table;
		previous = ntohs(path->incoming);
		if (paths && memcmp(path->scope, old->directions[0]->path.scope,
				    sizeof(path->scope)))
			goto fail_table;
		if (session) {
			struct bee_endpoint *ep = bee_endpoint_create(session, path->scope, key);

			if (IS_ERR(ep)) {
				err = PTR_ERR(ep);
				goto fail_table;
			}
			/* 初始授权归会话所有，换表时只撤销独立的路径密钥。 */
			offload->endpoint = ep;
			offload->key = NULL;
		}

		/* 两张表在 RCU 宽限期内共用同一把锁和重放窗口。 */
		if (old && !endpoint) {
			direction = bee_find_label(old, previous);
			if (direction) {
				if (memcmp(&direction->source, &source, addr_len) ||
				    memcmp(&direction->target, &target, addr_len) ||
				    memcmp(&direction->path, path, sizeof(*path)) ||
				    memchr_inv(record->rx, 0, 32) || memchr_inv(record->tx, 0, 32))
					goto fail_table;
				refcount_inc(&direction->refs);
				offload->directions[offload->count++] = direction;
				continue;
			}
		}
		if ((old || windows) && (!memchr_inv(record->rx, 0, 32) ||
					 !memchr_inv(record->tx, 0, 32)))
			goto fail_table;
		direction = kzalloc(sizeof(*direction), GFP_KERNEL);
		if (!direction) {
			err = -ENOMEM;
			goto fail_table;
		}
		refcount_set(&direction->refs, 1);
		direction->source = source;
		direction->target = target;
		direction->path = *path;
		if (paths) {
			memcpy(&direction->egress, entry + hop_len, sizeof(direction->egress));
			if (!bee_path_valid(offload, direction)) {
				kfree_sensitive(direction);
				goto fail_table;
			}
		} else {
			memcpy(direction->egress.path, session ? session->tx_path : path->path, 16);
			memcpy(direction->egress.generation,
			       session ? session->tx_generation : path->generation, 4);
			if (session)
				direction->egress.ttl = session->ttl;
		}
		offload->directions[offload->count++] = direction;
		if (windows) {
			u64 highest = be64_to_cpu(windows[index].highest);
			unsigned int j;

			direction->highest = highest;
			for (j = 0; j < ARRAY_SIZE(direction->words); j++)
				direction->words[j] = be64_to_cpu(windows[index].words[j]);
			/* 空窗口和已接收计数器零的窗口都允许 highest 为零。 */
			if (highest && !(direction->words[(highest / 64) % ARRAY_SIZE(direction->words)] &
					 BIT_ULL(highest % 64)))
				goto fail_table;
		}
		spin_lock_init(&direction->lock);
		hmac_sha256_preparekey(&direction->rx, record->rx, 32);
		hmac_sha256_preparekey(&direction->tx, record->tx, 32);
	}
	up_read(&key->sem);
	return offload;
fail_table:
	up_read(&key->sem);
	bee_offload_free(offload, false);
	return ERR_PTR(err);
fail:
	up_read(&key->sem);
	key_ref_put(ref);
	return ERR_PTR(err);
}

int bee_offload_replace(struct bee_offload *old, struct bee_offload *next, u32 seconds)
{
	if (!bee_offload_active(old) || key_validate(next->key))
		return -ETIME;
	next->slot = old->slot;
	return bee_lease_set(old->slot, seconds, true);
}

int bee_offload_start(struct bee_offload *offload, unsigned int slot, u32 seconds)
{
	if (offload->endpoint ? !bee_endpoint_active(offload->endpoint) : key_validate(offload->key))
		return -ETIME;
	offload->slot = slot;
	return bee_lease_set(slot, seconds, false);
}

bool bee_offload_active(const struct bee_offload *offload)
{
	return !bee_lease_expired(offload->slot) &&
	       (!offload->key || !key_validate(offload->key)) &&
	       (!offload->endpoint || bee_endpoint_active(offload->endpoint));
}

bool bee_offload_conflicts(const struct bee_offload *a, const struct bee_offload *b)
{
	unsigned int i, j;

	if ((a->key && a->key == b->key) || bee_endpoint_conflicts(a->endpoint, b->endpoint))
		return true;
	for (i = 0; i < a->count; i++)
		for (j = 0; j < b->count; j++)
			if (bee_direction_conflicts(a->directions[i], b->directions[j]))
				return true;
	return false;
}

static void bee_mac_init(struct hmac_sha256_ctx *ctx, const struct bee_direction *direction, bool send)
{
	static const u8 domain[] = "mesh-hop-frame-v1";
	const struct bee_hop_path *path = &direction->path;

	hmac_sha256_init(ctx, send ? &direction->tx : &direction->rx);
	hmac_sha256_update(ctx, domain, sizeof(domain));
	hmac_sha256_update(ctx, path->scope, sizeof(path->scope));
	hmac_sha256_update(ctx, send ? direction->egress.path : path->path, sizeof(path->path));
	hmac_sha256_update(ctx, send ? direction->egress.generation : path->generation,
			   sizeof(path->generation));
	hmac_sha256_update(ctx, send ? path->tx_epoch : path->rx_epoch, 16);
}

static bool bee_hop_mac(const struct bee_direction *direction, struct sk_buff *skb, bool send)
{
	struct hmac_sha256_ctx ctx;
	u8 chunk[256], digest[SHA256_DIGEST_SIZE], tag[BEE_HOP_TAG];
	unsigned int offset = 0, len = skb->len - BEE_HOP_TAG;
	bool valid;

	bee_mac_init(&ctx, direction, send);
	while (offset < len) {
		unsigned int size = min_t(unsigned int, sizeof(chunk), len - offset);
		const u8 *bytes = skb_header_pointer(skb, offset, size, chunk);

		if (!bytes) {
			memzero_explicit(&ctx, sizeof(ctx));
			return false;
		}
		hmac_sha256_update(&ctx, bytes, size);
		offset += size;
	}
	hmac_sha256_final(&ctx, digest);
	if (send)
		valid = !skb_store_bits(skb, len, digest, BEE_HOP_TAG);
	else
		valid = !skb_copy_bits(skb, len, tag, sizeof(tag)) &&
			!crypto_memneq(digest, tag, sizeof(tag));
	memzero_explicit(digest, sizeof(digest));
	return valid;
}

/* 以路径身份做最高随机权重选择，删除一条路径不会重排其余流。 */
static const struct bee_direction *bee_flow_path(const struct bee_offload *offload,
						 const struct sk_buff *skb)
{
	const struct bee_direction *best = offload->directions[0];
	u32 flow, score = 0;
	unsigned int i;

	if (offload->count == 1)
		return best;
	flow = __skb_get_hash_symmetric(skb);
	for (i = 0; i < offload->count; i++) {
		const struct bee_direction *candidate = offload->directions[i];
		u32 rank = jhash(candidate->egress.path, sizeof(candidate->egress.path), flow);

		if (rank > score) {
			score = rank;
			best = candidate;
		}
	}
	return best;
}

static void bee_endpoint_xmit(struct bee_offload *offload, struct sk_buff *skb)
{
	const struct bee_direction *direction = bee_flow_path(offload, skb);
	unsigned int len = skb->len;
	struct sk_buff_head frames;

	__skb_queue_head_init(&frames);
	if (!bee_offload_active(offload) ||
	    !bee_endpoint_seal(offload->endpoint, skb, ntohs(direction->path.outgoing),
			       ntohs(direction->path.budget), direction->egress.ttl, &frames))
		goto fail;
	while ((skb = __skb_dequeue(&frames))) {
		if (!bee_hop_mac(direction, skb, true) || !bee_offload_active(offload))
			goto fail;
		if (skb_queue_empty(&frames)) {
			atomic64_inc(&bee_stats.tx_encapsulated);
			atomic64_add(len, &bee_stats.tx_bytes);
		}
		if (bee_dco_udp_send(skb, &direction->target, direction->path.target_port,
				     offload->ipv6)) {
			__skb_queue_purge(&frames);
			return;
		}
	}
	return;
fail:
	if (bee_lease_expired(offload->slot))
		atomic64_inc(&bee_stats.tx_lease_expired);
	else
		atomic64_inc(&bee_stats.tx_errors);
	kfree_skb(skb);
	__skb_queue_purge(&frames);
}

void bee_offload_xmit(const struct bee_binding *bindings, struct sk_buff *skb)
{
	unsigned int i;

	if (!skb_frags_readable(skb)) {
		atomic64_inc(&bee_stats.tx_errors);
		kfree_skb(skb);
		return;
	}
	for (i = 0; i < BEE_MAX_ENDPOINTS; i++) {
		struct bee_offload *entry = rcu_dereference_bh(bindings[i].offload);

		if (entry && entry->endpoint && bee_endpoint_matches(entry->endpoint, skb)) {
			bee_endpoint_xmit(entry, skb);
			return;
		}
	}
	atomic64_inc(&bee_stats.tx_no_route);
	kfree_skb(skb);
}

int bee_offload_receive(const struct bee_binding *bindings, struct sk_buff *skb)
{
	struct bee_offload *offload = NULL;
	struct bee_direction *direction = NULL;
	unsigned int i;
	struct sk_buff *trailer;
	u8 header[BEE_HEADER];
	u64 counter;
	unsigned int len;
	u16 label;
	bool active, accepted;
	atomic64_t *reject = &bee_stats.rx_errors;

	if (skb_copy_bits(skb, sizeof(struct udphdr), header, 1) ||
	    (header[0] != BEE_DATA && header[0] != BEE_FRAGMENT))
		return 1;
	if (skb_is_gso(skb) || skb->len < sizeof(struct udphdr) + BEE_HEADER + BEE_HOP_TAG ||
	    skb_copy_bits(skb, sizeof(struct udphdr), header, sizeof(header)))
		goto drop;
	len = skb->len - sizeof(struct udphdr) - BEE_HOP_TAG;
	label = bee_data_label(header, len);
	for (i = 0; i < BEE_MAX_ENDPOINTS; i++) {
		struct bee_offload *entry = rcu_dereference_bh(bindings[i].offload);

		if (!entry)
			continue;
		offload = entry;
		direction = bee_find_label(entry, label);
		if (direction || !entry->endpoint)
			break;
	}
	if (!offload || ((direction || !offload->endpoint) && !bee_offload_active(offload))) {
		reject = &bee_stats.rx_inactive;
		goto drop;
	}
	if (!direction) {
		reject = &bee_stats.rx_unknown_label;
		goto drop;
	}
	if (skb->protocol != htons(offload->ipv6 ? ETH_P_IPV6 : ETH_P_IP))
		goto drop;
	if ((offload->ipv6 ? !ipv6_addr_equal(&ipv6_hdr(skb)->saddr, &direction->source.in6) :
			     ip_hdr(skb)->saddr != direction->source.ip) ||
	    udp_hdr(skb)->source != direction->path.source_port) {
		reject = &bee_stats.rx_bad_source;
		goto drop;
	}
	if ((offload->endpoint ? !netif_running(bee_dev) : header[1] <= 1) ||
	    len + BEE_HOP_TAG > ntohs(direction->path.budget) ||
	    !pskb_may_pull(skb, sizeof(struct udphdr)))
		goto drop;
	skb_pull(skb, sizeof(struct udphdr));
	counter = get_unaligned_be64(header + 4);
	if (!bee_hop_mac(direction, skb, false)) {
		reject = &bee_stats.rx_auth_errors;
		goto drop;
	}
	if (skb_shared(skb) ||
	    ((skb_cloned(skb) || skb_has_shared_frag(skb) || skb_has_frag_list(skb)) &&
	     skb_cow_data(skb, 0, &trailer) < 0))
		goto drop;
	if (offload->endpoint &&
	    !bee_endpoint_open(offload->endpoint, skb, counter, header[0] == BEE_FRAGMENT)) {
		reject = &bee_stats.rx_auth_errors;
		goto drop;
	}
	spin_lock(&direction->lock);
	active = bee_offload_active(offload);
	accepted = active &&
		bee_replay_commit(&direction->highest, direction->words, counter) &&
		(!offload->endpoint || bee_endpoint_commit(offload->endpoint, counter));
	spin_unlock(&direction->lock);
	if (!accepted) {
		reject = active ? &bee_stats.rx_replay : &bee_stats.rx_inactive;
		goto drop;
	}
	if (offload->endpoint) {
		skb = bee_endpoint_receive(offload->endpoint, skb, header[0] == BEE_FRAGMENT);
		if (IS_ERR_OR_NULL(skb)) {
			if (IS_ERR(skb))
				atomic64_inc(&bee_stats.rx_errors);
			return 0;
		}
		if (!bee_offload_active(offload)) {
			reject = &bee_stats.rx_inactive;
			goto drop;
		}
	}
	skb_scrub_packet(skb, false);
	skb->ip_summed = CHECKSUM_NONE;
	skb_reset_network_header(skb);
	if (offload->endpoint) {
		unsigned int bytes = skb->len;

		skb->dev = bee_dev;
		skb_reset_mac_header(skb);
		if (netif_rx(skb) == NET_RX_SUCCESS) {
			atomic64_inc(&bee_stats.rx_packets);
			atomic64_add(bytes, &bee_stats.rx_bytes);
			dev_sw_netstats_rx_add(bee_dev, bytes);
		} else {
			atomic64_inc(&bee_stats.rx_errors);
		}
		return 0;
	}
	header[1]--;
	put_unaligned(direction->path.outgoing, (__be16 *)(header + 2));
	if (skb_store_bits(skb, 0, header, sizeof(header)) || !bee_hop_mac(direction, skb, true))
		goto drop;
	if (!bee_dco_udp_send(skb, &direction->target, direction->path.target_port, offload->ipv6)) {
		atomic64_inc(&bee_stats.relay_packets);
		atomic64_add(len + BEE_HOP_TAG, &bee_stats.relay_bytes);
	}
	return 0;
drop:
	atomic64_inc(reject);
	kfree_skb(skb);
	return 0;
}

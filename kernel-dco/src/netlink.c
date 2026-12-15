// SPDX-License-Identifier: GPL-2.0-or-later
#include <keys/user-type.h>
#include <linux/key.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <net/genetlink.h>

#include "datapath.h"
#include "netlink.h"
#include "socket.h"
#include "lease.h"

/* 扩展编号保留既有 Netislink 接口的编号。 */
enum {
	BEE_DCO_CMD_SELFTEST_RX = BEE_DCO_CMD_STATE_GET + 1,
	BEE_DCO_CMD_SOCKET_SET,
	BEE_DCO_CMD_SOCKET_CLEAR,
	BEE_DCO_CMD_LEASE_SET,
	BEE_DCO_CMD_LEASE_GET,
	BEE_DCO_CMD_KEY_INSTALL,
	BEE_DCO_CMD_RELAY_SET,
	BEE_DCO_CMD_ENDPOINT_SET,
	BEE_DCO_CMD_RELAY_REPLACE,
};
enum {
	BEE_DCO_A_PAYLOAD = BEE_DCO_A_MAX + 1,
	BEE_DCO_A_RX_PACKETS,
	BEE_DCO_A_RX_BYTES,
	BEE_DCO_A_RX_NO_PEER,
	BEE_DCO_A_RX_ERRORS,
	BEE_DCO_A_SOCKET_FD,
	BEE_DCO_A_LEASE_SECONDS,
	BEE_DCO_A_LEASE_ACTIVE,
	BEE_DCO_A_LEASE_REMAINING_MS,
	BEE_DCO_A_LEASE_EXPIRATIONS,
	BEE_DCO_A_TX_LEASE_EXPIRED,
	BEE_DCO_A_TX_UDP_SENT,
	BEE_DCO_A_TX_UDP_ERRORS,
	BEE_DCO_A_RX_BAD_SOURCE,
	BEE_DCO_A_KEY_SERIAL,
	BEE_DCO_A_KEY_EPOCH,
	BEE_DCO_A_KEY_INSTALLED,
	BEE_DCO_A_NEXT_SERIAL,
	BEE_DCO_A_EXT_MAX = BEE_DCO_A_NEXT_SERIAL,
};

#define BEE_KEY_LEN 32

struct bee_dco_key {
	struct rcu_head rcu;
	u8 tx[BEE_KEY_LEN];
	u8 rx[BEE_KEY_LEN];
	u64 send_counter;
	u32 epoch;
};

static void bee_key_free_rcu(struct rcu_head *head)
{
	struct bee_dco_key *key = container_of(head, struct bee_dco_key, rcu);

	memzero_explicit(key, sizeof(*key));
	kfree(key);
}

struct bee_peer {
	struct list_head list;
	struct rcu_head rcu;
	struct bee_dco_key __rcu *key;
	u32 id;
	u8 pubkey[32];
	u32 ipv4;
	u16 port;
	bool enabled;
};

struct bee_route {
	struct list_head list;
	struct rcu_head rcu;
	u32 addr;
	u8 prefixlen;
	u32 peer_id;
};

static LIST_HEAD(peers);
static LIST_HEAD(routes);
static DEFINE_MUTEX(config_lock);
static DEFINE_SPINLOCK(endpoint_lock);

static const struct nla_policy endpoint_policy[BEE_DCO_ENDPOINT_A_MAX + 1] = {
	[BEE_DCO_ENDPOINT_A_IPV4] = { .type = NLA_U32 },
	[BEE_DCO_ENDPOINT_A_PORT] = { .type = NLA_U16 },
};

static const struct nla_policy prefix_policy[BEE_DCO_PREFIX_A_MAX + 1] = {
	[BEE_DCO_PREFIX_A_ADDR] = { .type = NLA_U32 },
	[BEE_DCO_PREFIX_A_PREFIXLEN] = NLA_POLICY_MAX(NLA_U8, 32),
};

static const struct nla_policy bee_policy[BEE_DCO_A_EXT_MAX + 1] = {
	[BEE_DCO_A_NEXT_SERIAL] = { .type = NLA_U32 },
	[BEE_DCO_A_KEY_SERIAL] = { .type = NLA_U32 },
	[BEE_DCO_A_KEY_EPOCH] = { .type = NLA_U32 },
	[BEE_DCO_A_PAYLOAD] = { .type = NLA_BINARY },
	[BEE_DCO_A_SOCKET_FD] = { .type = NLA_U32 },
	[BEE_DCO_A_LEASE_SECONDS] = NLA_POLICY_RANGE(NLA_U32, 1, 60),
	[BEE_DCO_A_FEATURES] = { .type = NLA_U32 },
	[BEE_DCO_A_PEER_ID] = { .type = NLA_U32 },
	[BEE_DCO_A_PEER_PUBKEY] = NLA_POLICY_EXACT_LEN(32),
	[BEE_DCO_A_PEER_ENDPOINT4] = NLA_POLICY_NESTED(endpoint_policy),
	[BEE_DCO_A_ROUTE_PREFIX4] = NLA_POLICY_NESTED(prefix_policy),
	[BEE_DCO_A_ROUTE_PEER_ID] = { .type = NLA_U32 },
	[BEE_DCO_A_ENABLED] = NLA_POLICY_MAX(NLA_U8, 1),
	[BEE_DCO_A_PEER_COUNT] = { .type = NLA_U32 },
	[BEE_DCO_A_ROUTE_COUNT] = { .type = NLA_U32 },
};

static struct bee_peer *find_peer(u32 id)
{
	struct bee_peer *peer;

	list_for_each_entry(peer, &peers, list)
		if (peer->id == id)
			return peer;
	return NULL;
}

bool bee_peer_enabled(u32 id)
{
	struct bee_peer *peer;
	bool enabled = false;

	rcu_read_lock();
	list_for_each_entry_rcu(peer, &peers, list) {
		if (peer->id == id) {
			enabled = READ_ONCE(peer->enabled);
			break;
		}
	}
	rcu_read_unlock();
	return enabled;
}

bool bee_peer_endpoint(u32 id, __be32 *addr, __be16 *port)
{
	struct bee_peer *peer;
	bool found = false;

	rcu_read_lock();
	list_for_each_entry_rcu(peer, &peers, list) {
		if (peer->id != id)
			continue;
		spin_lock_bh(&endpoint_lock);
		if (READ_ONCE(peer->enabled) && peer->ipv4 && peer->port) {
			*addr = htonl(peer->ipv4);
			*port = htons(peer->port);
			found = true;
		}
		spin_unlock_bh(&endpoint_lock);
		break;
	}
	rcu_read_unlock();
	return found;
}

static struct bee_route *find_route(u32 addr, u8 prefixlen)
{
	struct bee_route *route;

	list_for_each_entry(route, &routes, list)
		if (route->addr == addr && route->prefixlen == prefixlen)
			return route;
	return NULL;
}

/* 发送回调可能处于软中断上下文，因此路由读取使用 RCU。 */
bool bee_route_lookup(u32 addr, u32 *peer_id)
{
	struct bee_route *route;
	int best = -1;

	rcu_read_lock();
	list_for_each_entry_rcu(route, &routes, list) {
		u32 mask = route->prefixlen ? U32_MAX << (32 - route->prefixlen) : 0;

		if ((addr & mask) == (route->addr & mask) && route->prefixlen > best) {
			best = route->prefixlen;
			*peer_id = route->peer_id;
		}
	}
	rcu_read_unlock();
	return best >= 0;
}

static int bee_caps_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = genlmsg_new(nla_total_size(sizeof(u32)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;

	hdr = genlmsg_put_reply(reply, info, &bee_dco_family, 0,
				BEE_DCO_CMD_CAPS_GET);
	if (!hdr || nla_put_u32(reply, BEE_DCO_A_FEATURES,
				BEE_DCO_FEATURE_CONFIG | BEE_DCO_FEATURE_RELAY |
				BEE_DCO_FEATURE_ENDPOINT | BEE_DCO_FEATURE_BOUND_CONTROL |
				BEE_DCO_FEATURE_BIND_LEASE | BEE_DCO_FEATURE_RELAY_REPLACE)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int bee_peer_add(struct sk_buff *skb, struct genl_info *info)
{
	struct bee_peer *peer;
	u32 id;
	int err = 0;

	if (!info->attrs[BEE_DCO_A_PEER_ID] ||
	    !info->attrs[BEE_DCO_A_PEER_PUBKEY])
		return -EINVAL;
	id = nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]);
	peer = kzalloc_obj(*peer);
	if (!peer)
		return -ENOMEM;
	peer->id = id;
	nla_memcpy(peer->pubkey, info->attrs[BEE_DCO_A_PEER_PUBKEY], 32);
	mutex_lock(&config_lock);
	if (find_peer(id))
		err = -EEXIST;
	else
		list_add_rcu(&peer->list, &peers);
	mutex_unlock(&config_lock);
	if (err)
		kfree(peer);
	return err;
}

static void bee_peer_key_free(struct bee_peer *peer)
{
	struct bee_dco_key *key = rcu_dereference_protected(peer->key,
						lockdep_is_held(&config_lock));

	if (key)
		call_rcu(&key->rcu, bee_key_free_rcu);
}

static int bee_key_install(struct sk_buff *skb, struct genl_info *info)
{
	const struct user_key_payload *payload;
	struct bee_dco_key *new_key, *old_key;
	struct bee_peer *peer;
	struct key *key;
	key_ref_t ref;
	int err;

	if (!info->attrs[BEE_DCO_A_PEER_ID] ||
	    !info->attrs[BEE_DCO_A_KEY_SERIAL] ||
	    !info->attrs[BEE_DCO_A_KEY_EPOCH])
		return -EINVAL;
	ref = lookup_user_key(nla_get_u32(info->attrs[BEE_DCO_A_KEY_SERIAL]),
			      0, KEY_NEED_SEARCH);
	if (IS_ERR(ref))
		return PTR_ERR(ref);
	key = key_ref_to_ptr(ref);
	new_key = kzalloc_obj(*new_key);
	if (!new_key) {
		err = -ENOMEM;
		goto put_key;
	}
	down_read(&key->sem);
	err = key_validate(key);
	if (err)
		goto unlock_key;
	if (key->type != &key_type_logon) {
		err = -EINVAL;
		goto unlock_key;
	}
	payload = user_key_payload_locked(key);
	if (!payload || payload->datalen != 2 * BEE_KEY_LEN) {
		err = -EINVAL;
		goto unlock_key;
	}
	memcpy(new_key->tx, payload->data, BEE_KEY_LEN);
	memcpy(new_key->rx, payload->data + BEE_KEY_LEN, BEE_KEY_LEN);
	new_key->epoch = nla_get_u32(info->attrs[BEE_DCO_A_KEY_EPOCH]);
	up_read(&key->sem);
	mutex_lock(&config_lock);
	peer = find_peer(nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]));
	if (!peer) {
		err = -ENOENT;
	} else {
		old_key = rcu_dereference_protected(peer->key,
						 lockdep_is_held(&config_lock));
		rcu_assign_pointer(peer->key, new_key);
		if (old_key)
			call_rcu(&old_key->rcu, bee_key_free_rcu);
		new_key = NULL;
		err = 0;
	}
	mutex_unlock(&config_lock);
	goto free_key;
unlock_key:
	up_read(&key->sem);
free_key:
	if (new_key) {
		memzero_explicit(new_key, sizeof(*new_key));
		kfree(new_key);
	}
put_key:
	key_put(key);
	return err;
}

static int bee_peer_del(struct sk_buff *skb, struct genl_info *info)
{
	struct bee_route *route, *tmp;
	struct bee_peer *peer;
	u32 id;

	if (!info->attrs[BEE_DCO_A_PEER_ID])
		return -EINVAL;
	id = nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]);
	mutex_lock(&config_lock);
	peer = find_peer(id);
	if (peer) {
		list_for_each_entry_safe(route, tmp, &routes, list) {
			if (route->peer_id == id) {
				list_del_rcu(&route->list);
				kfree_rcu(route, rcu);
			}
		}
		list_del_rcu(&peer->list);
		bee_peer_key_free(peer);
		kfree_rcu(peer, rcu);
	}
	mutex_unlock(&config_lock);
	return peer ? 0 : -ENOENT;
}

static int bee_peer_update(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[BEE_DCO_ENDPOINT_A_MAX + 1];
	struct bee_peer *peer;
	bool endpoint = info->genlhdr->cmd == BEE_DCO_CMD_PEER_SET_ENDPOINT;
	int err;

	if (!info->attrs[BEE_DCO_A_PEER_ID])
		return -EINVAL;
	if (endpoint) {
		if (!info->attrs[BEE_DCO_A_PEER_ENDPOINT4])
			return -EINVAL;
		err = nla_parse_nested(tb, BEE_DCO_ENDPOINT_A_MAX,
				       info->attrs[BEE_DCO_A_PEER_ENDPOINT4],
				       endpoint_policy, info->extack);
		if (err)
			return err;
		if (!tb[BEE_DCO_ENDPOINT_A_IPV4] || !tb[BEE_DCO_ENDPOINT_A_PORT])
			return -EINVAL;
	} else if (!info->attrs[BEE_DCO_A_ENABLED]) {
		return -EINVAL;
	}
	mutex_lock(&config_lock);
	peer = find_peer(nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]));
	if (peer && endpoint) {
		spin_lock_bh(&endpoint_lock);
		peer->ipv4 = nla_get_u32(tb[BEE_DCO_ENDPOINT_A_IPV4]);
		peer->port = nla_get_u16(tb[BEE_DCO_ENDPOINT_A_PORT]);
		spin_unlock_bh(&endpoint_lock);
	} else if (peer) {
		WRITE_ONCE(peer->enabled, nla_get_u8(info->attrs[BEE_DCO_A_ENABLED]));
	}
	mutex_unlock(&config_lock);
	return peer ? 0 : -ENOENT;
}

static int bee_route_change(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[BEE_DCO_PREFIX_A_MAX + 1];
	bool add = info->genlhdr->cmd == BEE_DCO_CMD_ROUTE_ADD;
	struct bee_route *route;
	u32 addr, peer_id = 0;
	u8 prefixlen;
	int err;

	if (!info->attrs[BEE_DCO_A_ROUTE_PREFIX4] ||
	    (add && !info->attrs[BEE_DCO_A_ROUTE_PEER_ID]))
		return -EINVAL;
	err = nla_parse_nested(tb, BEE_DCO_PREFIX_A_MAX,
			       info->attrs[BEE_DCO_A_ROUTE_PREFIX4],
			       prefix_policy, info->extack);
	if (err)
		return err;
	if (!tb[BEE_DCO_PREFIX_A_ADDR] || !tb[BEE_DCO_PREFIX_A_PREFIXLEN])
		return -EINVAL;
	addr = nla_get_u32(tb[BEE_DCO_PREFIX_A_ADDR]);
	prefixlen = nla_get_u8(tb[BEE_DCO_PREFIX_A_PREFIXLEN]);
	if (add)
		peer_id = nla_get_u32(info->attrs[BEE_DCO_A_ROUTE_PEER_ID]);
	mutex_lock(&config_lock);
	route = find_route(addr, prefixlen);
	if (!add) {
		if (!route)
			err = -ENOENT;
		else {
			list_del_rcu(&route->list);
			kfree_rcu(route, rcu);
			err = 0;
		}
	} else if (!find_peer(peer_id)) {
		err = -ENOENT;
	} else if (route) {
		err = -EEXIST;
	} else {
		route = kzalloc_obj(*route);
		if (!route) {
			err = -ENOMEM;
		} else {
			route->addr = addr;
			route->prefixlen = prefixlen;
			route->peer_id = peer_id;
			list_add_rcu(&route->list, &routes);
			err = 0;
		}
	}
	mutex_unlock(&config_lock);
	return err;
}

static int bee_selftest_rx(struct sk_buff *skb, struct genl_info *info)
{
	struct bee_dco_hdr *hdr;
	struct nlattr *payload = info->attrs[BEE_DCO_A_PAYLOAD];
	struct sk_buff *packet;
	unsigned int len;

	if (!info->attrs[BEE_DCO_A_PEER_ID] || !payload)
		return -EINVAL;
	len = nla_len(payload);
	if (len > U16_MAX)
		return -EMSGSIZE;
	packet = alloc_skb(64 + sizeof(*hdr) + len, GFP_KERNEL);
	if (!packet)
		return -ENOMEM;
	skb_reserve(packet, 64);
	hdr = skb_put(packet, sizeof(*hdr));
	hdr->peer_id = htonl(nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]));
	hdr->flags = 0;
	hdr->len = htons(len);
	nla_memcpy(skb_put(packet, len), payload, len);
	return bee_dco_deencapsulate(packet);
}

static int bee_state_get(struct sk_buff *skb, struct genl_info *info)
{
	struct bee_peer *peer;
	struct bee_route *route;
	struct sk_buff *reply;
	u32 peer_count = 0, route_count = 0, epoch = 0;
	bool requested = !!info->attrs[BEE_DCO_A_PEER_ID], installed = false;
	void *hdr;

	mutex_lock(&config_lock);
	list_for_each_entry(peer, &peers, list)
		peer_count++;
	list_for_each_entry(route, &routes, list)
		route_count++;
	if (requested) {
		struct bee_dco_key *key;

		peer = find_peer(nla_get_u32(info->attrs[BEE_DCO_A_PEER_ID]));
		if (!peer) {
			mutex_unlock(&config_lock);
			return -ENOENT;
		}
		key = rcu_dereference_protected(peer->key, lockdep_is_held(&config_lock));
		if (key) {
			installed = true;
			epoch = key->epoch;
		}
	}
	mutex_unlock(&config_lock);
	reply = genlmsg_new(4 * nla_total_size(sizeof(u32)) +
			    13 * nla_total_size_64bit(sizeof(u64)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &bee_dco_family, 0,
				BEE_DCO_CMD_STATE_GET);
	if (!hdr || nla_put_u32(reply, BEE_DCO_A_PEER_COUNT, peer_count) ||
	    nla_put_u32(reply, BEE_DCO_A_ROUTE_COUNT, route_count) ||
	    (requested && (nla_put_u8(reply, BEE_DCO_A_KEY_INSTALLED, installed) ||
			   nla_put_u32(reply, BEE_DCO_A_KEY_EPOCH, epoch))) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_LEASE_EXPIRED,
			      atomic64_read(&bee_stats.tx_lease_expired), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_PACKETS,
			      atomic64_read(&bee_stats.tx_packets), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_ENCAPSULATED,
			      atomic64_read(&bee_stats.tx_encapsulated), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_NO_ROUTE,
			      atomic64_read(&bee_stats.tx_no_route), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_ERRORS,
			      atomic64_read(&bee_stats.tx_errors), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_BYTES,
			      atomic64_read(&bee_stats.tx_bytes), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_RX_PACKETS,
			      atomic64_read(&bee_stats.rx_packets), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_RX_BYTES,
			      atomic64_read(&bee_stats.rx_bytes), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_RX_NO_PEER,
			      atomic64_read(&bee_stats.rx_no_peer), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_RX_ERRORS,
			      atomic64_read(&bee_stats.rx_errors), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_UDP_SENT,
			      atomic64_read(&bee_stats.tx_udp_sent), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_TX_UDP_ERRORS,
			      atomic64_read(&bee_stats.tx_udp_errors), BEE_DCO_A_PAD) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_RX_BAD_SOURCE,
			      atomic64_read(&bee_stats.rx_bad_source), BEE_DCO_A_PAD)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

void bee_dco_config_free(void)
{
	struct bee_peer *peer, *ptmp;
	struct bee_route *route, *rtmp;

	mutex_lock(&config_lock);
	list_for_each_entry_safe(route, rtmp, &routes, list) {
		list_del_rcu(&route->list);
		kfree_rcu(route, rcu);
	}
	list_for_each_entry_safe(peer, ptmp, &peers, list) {
		list_del_rcu(&peer->list);
		bee_peer_key_free(peer);
		kfree_rcu(peer, rcu);
	}
	mutex_unlock(&config_lock);
}

static int bee_socket_set(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *serial = info->attrs[BEE_DCO_A_KEY_SERIAL];
	struct nlattr *seconds = info->attrs[BEE_DCO_A_LEASE_SECONDS];

	if (!info->attrs[BEE_DCO_A_SOCKET_FD])
		return -EINVAL;
	if (!!seconds != !!serial || !!serial != (info->genlhdr->cmd != BEE_DCO_CMD_SOCKET_SET) ||
	    (serial && !nla_get_u32(serial)))
		return -EINVAL;
	return bee_dco_socket_set(nla_get_u32(info->attrs[BEE_DCO_A_SOCKET_FD]),
				  serial ? nla_get_u32(serial) : 0,
				  seconds ? nla_get_u32(seconds) : 0,
				  info->genlhdr->cmd == BEE_DCO_CMD_ENDPOINT_SET);
}

static int bee_socket_control(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *serial = info->attrs[BEE_DCO_A_KEY_SERIAL];
	struct nlattr *fd = info->attrs[BEE_DCO_A_SOCKET_FD];
	struct nlattr *seconds = info->attrs[BEE_DCO_A_LEASE_SECONDS];

	struct nlattr *next = info->attrs[BEE_DCO_A_NEXT_SERIAL];

	if (!!next != (info->genlhdr->cmd == BEE_DCO_CMD_RELAY_REPLACE) ||
	    (next && (!serial || !nla_get_u32(next) || nla_get_u32(next) == nla_get_u32(serial))) ||
	    !!seconds != (info->genlhdr->cmd != BEE_DCO_CMD_SOCKET_CLEAR) ||
	    !!serial != !!fd || (serial && (!nla_get_u32(serial) || nla_get_u32(fd) > INT_MAX)))
		return -EINVAL;
	return bee_dco_socket_control(fd ? (int)nla_get_u32(fd) : -1,
				      serial ? nla_get_u32(serial) : 0,
				      seconds ? nla_get_u32(seconds) : 0,
				      next ? nla_get_u32(next) : 0);
}

static int bee_lease_get_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct bee_dco_lease_snapshot snapshot;
	struct sk_buff *reply;
	void *hdr;

	bee_lease_get(&snapshot);
	reply = genlmsg_new(3 * nla_total_size(sizeof(u32)) +
			    nla_total_size_64bit(sizeof(u64)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &bee_dco_family, 0,
				BEE_DCO_CMD_LEASE_GET);
	if (!hdr || nla_put_u8(reply, BEE_DCO_A_LEASE_ACTIVE, snapshot.active) ||
	    nla_put_u32(reply, BEE_DCO_A_LEASE_SECONDS, snapshot.seconds) ||
	    nla_put_u32(reply, BEE_DCO_A_LEASE_REMAINING_MS, snapshot.remaining_ms) ||
	    nla_put_u64_64bit(reply, BEE_DCO_A_LEASE_EXPIRATIONS,
			      snapshot.expirations, BEE_DCO_A_PAD)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int bee_config_cmd(struct sk_buff *skb, struct genl_info *info)
{
	bool encrypted = bee_dco_offload_bound();
	int err;

	switch (info->genlhdr->cmd) {
	case BEE_DCO_CMD_PEER_ADD: err = bee_peer_add(skb, info); break;
	case BEE_DCO_CMD_PEER_DEL: err = bee_peer_del(skb, info); break;
	case BEE_DCO_CMD_PEER_SET_ENDPOINT:
	case BEE_DCO_CMD_PEER_ENABLE: err = bee_peer_update(skb, info); break;
	case BEE_DCO_CMD_ROUTE_ADD:
	case BEE_DCO_CMD_ROUTE_DEL: err = bee_route_change(skb, info); break;
	case BEE_DCO_CMD_KEY_INSTALL:
		err = bee_key_install(skb, info);
		break;
	case BEE_DCO_CMD_ENDPOINT_SET:
	case BEE_DCO_CMD_RELAY_SET:
		return bee_socket_set(skb, info);
	case BEE_DCO_CMD_SOCKET_SET: err = bee_socket_set(skb, info); break;
	case BEE_DCO_CMD_SOCKET_CLEAR: err = bee_socket_control(skb, info); break;
	default: return -EINVAL;
	}
	if (!err && !encrypted)
		bee_lease_renew();
	return err;
}

static const struct genl_small_ops bee_dco_ops[] = {
	{ .cmd = BEE_DCO_CMD_RELAY_REPLACE, .doit = bee_socket_control,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_ENDPOINT_SET, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_RELAY_SET, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_KEY_INSTALL, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_LEASE_SET, .doit = bee_socket_control,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_LEASE_GET, .doit = bee_lease_get_cmd },
	{ .cmd = BEE_DCO_CMD_SOCKET_SET, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_SOCKET_CLEAR, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_CAPS_GET, .doit = bee_caps_get },
	{ .cmd = BEE_DCO_CMD_PEER_ADD, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_PEER_DEL, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_PEER_SET_ENDPOINT, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_ROUTE_ADD, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_ROUTE_DEL, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_PEER_ENABLE, .doit = bee_config_cmd,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_STATE_GET, .doit = bee_state_get },
	{ .cmd = BEE_DCO_CMD_SELFTEST_RX, .doit = bee_selftest_rx,
	  .flags = GENL_ADMIN_PERM },
};

struct genl_family bee_dco_family = {
	.name = "bee_dco",
	.version = 1,
	.module = THIS_MODULE,
	.policy = bee_policy,
	.maxattr = BEE_DCO_A_EXT_MAX,
	.small_ops = bee_dco_ops,
	.n_small_ops = ARRAY_SIZE(bee_dco_ops),
};

// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/module.h>
#include <net/genetlink.h>

#include "datapath.h"
#include "netlink.h"
#include "socket.h"
#include "lease.h"

static const struct nla_policy bee_policy[BEE_DCO_A_MAX + 1] = {
	[BEE_DCO_A_NEXT_SERIAL] = { .type = NLA_U32 },
	[BEE_DCO_A_KEY_SERIAL] = { .type = NLA_U32 },
	[BEE_DCO_A_SOCKET_FD] = { .type = NLA_U32 },
	[BEE_DCO_A_LEASE_SECONDS] = NLA_POLICY_RANGE(NLA_U32, 1, 60),
};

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
				BEE_DCO_FEATURE_RELAY |
				BEE_DCO_FEATURE_ENDPOINT | BEE_DCO_FEATURE_BOUND_CONTROL |
				BEE_DCO_FEATURE_BIND_LEASE | BEE_DCO_FEATURE_RELAY_REPLACE)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int bee_state_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	bool active;
	u8 mode;
	void *hdr;

	reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	mode = bee_dco_socket_state(&active);
	hdr = genlmsg_put_reply(reply, info, &bee_dco_family, 0,
				BEE_DCO_CMD_STATE_GET);
#define BEE_STAT(attr, field) nla_put_u64_64bit(reply, BEE_DCO_A_##attr, \
						atomic64_read(&bee_stats.field), BEE_DCO_A_PAD)
	if (!hdr || nla_put_u8(reply, BEE_DCO_A_BINDING_MODE, mode) ||
	    nla_put_u8(reply, BEE_DCO_A_BINDING_ACTIVE, active) ||
	    BEE_STAT(TX_PACKETS, tx_packets) ||
	    BEE_STAT(TX_ENCAPSULATED, tx_encapsulated) ||
	    BEE_STAT(TX_NO_ROUTE, tx_no_route) ||
	    BEE_STAT(TX_ERRORS, tx_errors) ||
	    BEE_STAT(TX_BYTES, tx_bytes) ||
	    BEE_STAT(TX_LEASE_EXPIRED, tx_lease_expired) ||
	    BEE_STAT(TX_UDP_SENT, tx_udp_sent) ||
	    BEE_STAT(TX_UDP_ERRORS, tx_udp_errors) ||
	    BEE_STAT(RX_PACKETS, rx_packets) ||
	    BEE_STAT(RX_BYTES, rx_bytes) ||
	    BEE_STAT(RX_UNKNOWN_LABEL, rx_unknown_label) ||
	    BEE_STAT(RX_BAD_SOURCE, rx_bad_source) ||
	    BEE_STAT(RX_INACTIVE, rx_inactive) ||
	    BEE_STAT(RX_AUTH_ERRORS, rx_auth_errors) ||
	    BEE_STAT(RX_REPLAY, rx_replay) ||
	    BEE_STAT(RX_ERRORS, rx_errors) ||
	    BEE_STAT(RELAY_PACKETS, relay_packets) ||
	    BEE_STAT(RELAY_BYTES, relay_bytes)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
#undef BEE_STAT
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static int bee_socket_set(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *serial = info->attrs[BEE_DCO_A_KEY_SERIAL];
	struct nlattr *seconds = info->attrs[BEE_DCO_A_LEASE_SECONDS];
	struct nlattr *fd = info->attrs[BEE_DCO_A_SOCKET_FD];

	if (!fd || nla_get_u32(fd) > INT_MAX || !seconds || !serial ||
	    !nla_get_u32(serial) || info->attrs[BEE_DCO_A_NEXT_SERIAL])
		return -EINVAL;
	return bee_dco_socket_set(nla_get_u32(fd),
				  nla_get_u32(serial), nla_get_u32(seconds),
				  info->genlhdr->cmd == BEE_DCO_CMD_ENDPOINT_SET);
}

static int bee_socket_control(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *serial = info->attrs[BEE_DCO_A_KEY_SERIAL];
	struct nlattr *fd = info->attrs[BEE_DCO_A_SOCKET_FD];
	struct nlattr *seconds = info->attrs[BEE_DCO_A_LEASE_SECONDS];
	struct nlattr *next = info->attrs[BEE_DCO_A_NEXT_SERIAL];

	if (!fd || nla_get_u32(fd) > INT_MAX || !serial || !nla_get_u32(serial) ||
	    !!next != (info->genlhdr->cmd == BEE_DCO_CMD_RELAY_REPLACE) ||
	    (next && (!nla_get_u32(next) || nla_get_u32(next) == nla_get_u32(serial))) ||
	    !!seconds != (info->genlhdr->cmd != BEE_DCO_CMD_SOCKET_CLEAR))
		return -EINVAL;
	return bee_dco_socket_control(nla_get_u32(fd), nla_get_u32(serial),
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

static const struct genl_small_ops bee_dco_ops[] = {
	{ .cmd = BEE_DCO_CMD_RELAY_REPLACE, .doit = bee_socket_control,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_ENDPOINT_SET, .doit = bee_socket_set,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_RELAY_SET, .doit = bee_socket_set,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_LEASE_SET, .doit = bee_socket_control,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_LEASE_GET, .doit = bee_lease_get_cmd },
	{ .cmd = BEE_DCO_CMD_SOCKET_CLEAR, .doit = bee_socket_control,
	  .flags = GENL_ADMIN_PERM },
	{ .cmd = BEE_DCO_CMD_CAPS_GET, .doit = bee_caps_get },
	{ .cmd = BEE_DCO_CMD_STATE_GET, .doit = bee_state_get },
};

struct genl_family bee_dco_family = {
	.name = "bee_dco",
	.version = 1,
	.module = THIS_MODULE,
	.policy = bee_policy,
	.maxattr = BEE_DCO_A_MAX,
	.small_ops = bee_dco_ops,
	.n_small_ops = ARRAY_SIZE(bee_dco_ops),
};

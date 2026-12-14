/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_DATAPATH_H
#define BEE_DCO_DATAPATH_H

#include <linux/atomic.h>
#include <linux/netdevice.h>

/* 占位头；后续替换为包含 E2E 标签、HopAuth 和 AEAD 的真实 Bee 帧格式。 */
struct bee_dco_hdr {
	__be32 peer_id;
	__be16 flags;
	__be16 len;
};

struct bee_dco_stats {
	atomic64_t tx_packets;
	atomic64_t tx_lease_expired;
	atomic64_t tx_encapsulated;
	atomic64_t tx_no_route;
	atomic64_t tx_errors;
	atomic64_t tx_bytes;
	atomic64_t tx_udp_sent;
	atomic64_t tx_udp_errors;
	atomic64_t rx_packets;
	atomic64_t rx_bytes;
	atomic64_t rx_no_peer;
	atomic64_t rx_errors;
	atomic64_t rx_bad_source;
};

extern struct bee_dco_stats bee_stats;
netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev);
int bee_dco_deencapsulate(struct sk_buff *skb);
bool bee_peer_enabled(u32 id);

#endif

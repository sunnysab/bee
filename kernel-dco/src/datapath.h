/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_DATAPATH_H
#define BEE_DCO_DATAPATH_H

#include <linux/atomic.h>
#include <linux/netdevice.h>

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
	atomic64_t rx_unknown_label;
	atomic64_t rx_inactive;
	atomic64_t rx_auth_errors;
	atomic64_t rx_replay;
	atomic64_t relay_packets;
	atomic64_t relay_bytes;
	atomic64_t rx_errors;
	atomic64_t rx_bad_source;
};

extern struct bee_dco_stats bee_stats;
netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev);

#endif

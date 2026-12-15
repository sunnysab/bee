// SPDX-License-Identifier: GPL-2.0-or-later
#include "datapath.h"
#include "socket.h"

struct bee_dco_stats bee_stats;

netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev)
{
	atomic64_inc(&bee_stats.tx_packets);
	bee_dco_data_xmit(skb);
	return NETDEV_TX_OK;
}

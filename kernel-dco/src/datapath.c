// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/skbuff.h>

#include "datapath.h"

netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev)
{
	/* 设备启用只改变链路状态，所有发送请求都丢弃。 */
	dev_core_stats_tx_dropped_inc(dev);
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

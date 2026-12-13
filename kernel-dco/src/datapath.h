/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_DATAPATH_H
#define BEE_DCO_DATAPATH_H

#include <linux/netdevice.h>

netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev);

#endif

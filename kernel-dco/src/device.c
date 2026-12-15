// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/if_arp.h>
#include <linux/netdevice.h>

#include "datapath.h"
#include "device.h"
#include "endpoint.h"

static const struct net_device_ops bee_dev_ops = {
	.ndo_start_xmit = bee_xmit,
};

void bee_dev_setup(struct net_device *dev)
{
	dev->netdev_ops = &bee_dev_ops;
	dev->type = ARPHRD_NONE;
	dev->flags = IFF_POINTOPOINT | IFF_NOARP;
	dev->priv_flags |= IFF_NO_QUEUE;
	dev->netns_immutable = true;
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	dev->mtu = 1408;
	dev->needed_headroom = LL_MAX_HEADER + 28 + BEE_HEADER;
	dev->needed_tailroom = BEE_HOP_TAG + 16;
	dev->features |= NETIF_F_SG;
}

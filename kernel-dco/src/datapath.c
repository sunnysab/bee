// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/ip.h>
#include <linux/skbuff.h>

#include "datapath.h"
#include "netlink.h"

struct bee_dco_stats bee_stats;

netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct bee_dco_hdr *hdr;
	struct iphdr ipbuf, *ip;
	u32 peer_id;
	unsigned int len = skb->len;

	atomic64_inc(&bee_stats.tx_packets);
	ip = skb_header_pointer(skb, 0, sizeof(ipbuf), &ipbuf);
	if (skb->protocol != htons(ETH_P_IP) || !ip || ip->version != 4 ||
	    !bee_route_lookup(ntohl(ip->daddr), &peer_id)) {
		atomic64_inc(&bee_stats.tx_no_route);
		goto out;
	}
	if (len > U16_MAX || skb_cow_head(skb, sizeof(*hdr))) {
		atomic64_inc(&bee_stats.tx_errors);
		goto out;
	}
	hdr = (struct bee_dco_hdr *)skb_push(skb, sizeof(*hdr));
	hdr->peer_id = htonl(peer_id);
	hdr->flags = 0;
	hdr->len = htons(len);
	atomic64_inc(&bee_stats.tx_encapsulated);
	atomic64_add(len, &bee_stats.tx_bytes);
	netdev_dbg(dev, "peer_id=%u inner_len=%u\n", peer_id, len);
out:
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

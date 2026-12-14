// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/ip.h>
#include <linux/skbuff.h>
#include <net/net_namespace.h>

#include "datapath.h"
#include "netlink.h"
#include "lease.h"
#include "socket.h"

struct bee_dco_stats bee_stats;

netdev_tx_t bee_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct bee_dco_hdr *hdr;
	struct iphdr ipbuf, *ip;
	__be32 addr;
	__be16 port;
	u32 peer_id;
	unsigned int len = skb->len;

	atomic64_inc(&bee_stats.tx_packets);
	if (bee_dco_data_xmit(skb))
		return NETDEV_TX_OK;
	if (bee_lease_expired()) {
		atomic64_inc(&bee_stats.tx_lease_expired);
		goto out;
	}
	ip = skb_header_pointer(skb, 0, sizeof(ipbuf), &ipbuf);
	if (skb->protocol != htons(ETH_P_IP) || !ip || ip->version != 4 ||
	    !bee_route_lookup(ntohl(ip->daddr), &peer_id)) {
		atomic64_inc(&bee_stats.tx_no_route);
		goto out;
	}
	if (!bee_peer_endpoint(peer_id, &addr, &port)) {
		atomic64_inc(&bee_stats.tx_udp_errors);
		goto out;
	}
	if (len > U16_MAX || skb_is_gso(skb) ||
	    (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb)) ||
	    skb_cow_head(skb, sizeof(*hdr))) {
		atomic64_inc(&bee_stats.tx_errors);
		goto out;
	}
	hdr = (struct bee_dco_hdr *)skb_push(skb, sizeof(*hdr));
	hdr->peer_id = htonl(peer_id);
	hdr->flags = 0;
	hdr->len = htons(len);
	atomic64_inc(&bee_stats.tx_encapsulated);
	atomic64_add(len, &bee_stats.tx_bytes);
	if (bee_dco_udp_send(skb, false, addr, port))
		atomic64_inc(&bee_stats.tx_udp_errors);
	else
		atomic64_inc(&bee_stats.tx_udp_sent);
	return NETDEV_TX_OK;
out:
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

/* 本函数始终接管 skb，可在软中断上下文调用。 */
int bee_dco_deencapsulate(struct sk_buff *skb)
{
	struct bee_dco_hdr *hdr;
	struct net_device *dev;
	unsigned int len;
	int err;

	if (bee_lease_expired()) {
		kfree_skb(skb);
		return -EACCES;
	}
	if (!pskb_may_pull(skb, sizeof(*hdr))) {
		err = -EINVAL;
		goto error;
	}
	hdr = (struct bee_dco_hdr *)skb->data;
	if (!bee_peer_enabled(ntohl(hdr->peer_id))) {
		atomic64_inc(&bee_stats.rx_no_peer);
		kfree_skb(skb);
		return -ENOENT;
	}
	len = skb->len - sizeof(*hdr);
	if (ntohs(hdr->len) != len) {
		err = -EINVAL;
		goto error;
	}
	dev = dev_get_by_name(&init_net, "bee0");
	if (!dev) {
		err = -ENODEV;
		goto error;
	}
	skb_pull(skb, sizeof(*hdr));
	skb->dev = dev;
	skb->protocol = htons(ETH_P_IP);
	skb_reset_network_header(skb);
	err = netif_rx(skb);
	if (err == NET_RX_SUCCESS) {
		atomic64_inc(&bee_stats.rx_packets);
		atomic64_add(len, &bee_stats.rx_bytes);
		DEV_STATS_INC(dev, rx_packets);
		DEV_STATS_ADD(dev, rx_bytes, len);
	} else {
		atomic64_inc(&bee_stats.rx_errors);
	}
	dev_put(dev);
	return err == NET_RX_SUCCESS ? 0 : -ENOBUFS;
error:
	atomic64_inc(&bee_stats.rx_errors);
	kfree_skb(skb);
	return err;
}

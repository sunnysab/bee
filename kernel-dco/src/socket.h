/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_SOCKET_H
#define BEE_DCO_SOCKET_H

#include <linux/types.h>

struct sk_buff;
struct net_device;
int bee_dco_socket_set(u32 fd);
int bee_dco_socket_clear(void);
int bee_dco_udp_send(struct sk_buff *skb, struct net_device *dev,
		     __be32 addr, __be16 port);

#endif

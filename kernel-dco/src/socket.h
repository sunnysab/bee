/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_SOCKET_H
#define BEE_DCO_SOCKET_H

#include <linux/types.h>

struct sk_buff;
int bee_dco_socket_set(u32 fd, u32 serial, u32 seconds, bool endpoint);
bool bee_dco_data_xmit(struct sk_buff *skb);
int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement);
void bee_dco_expire_offload(void);
bool bee_dco_offload_bound(void);
int bee_dco_udp_send(struct sk_buff *skb, bool offload,
		     __be32 addr, __be16 port);

#endif

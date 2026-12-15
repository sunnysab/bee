/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_SOCKET_H
#define BEE_DCO_SOCKET_H

#include <linux/types.h>

struct sk_buff;
enum bee_binding_mode {
	BEE_UNBOUND,
	BEE_RELAY,
	BEE_ENDPOINT,
};

enum bee_binding_mode bee_dco_socket_state(bool *active);
int bee_dco_socket_set(u32 fd, u32 serial, u32 seconds, bool endpoint);
void bee_dco_data_xmit(struct sk_buff *skb);
int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement);
void bee_dco_expire_offload(void);
int bee_dco_udp_send(struct sk_buff *skb, __be32 addr, __be16 port);

#endif

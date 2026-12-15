/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_SOCKET_H
#define BEE_DCO_SOCKET_H

#include <linux/types.h>
#include <net/ipv6.h>

static inline bool bee_valid_ipv6(const struct in6_addr *addr)
{
	return IS_ENABLED(CONFIG_IPV6) && !ipv6_addr_any(addr) && !ipv6_addr_v4mapped(addr) &&
	       !(ipv6_addr_type(addr) & (IPV6_ADDR_MULTICAST | IPV6_ADDR_LINKLOCAL));
}

union nf_inet_addr;
struct sk_buff;
struct bee_window;
struct bee_release;
#define BEE_MAX_ENDPOINTS 4

enum bee_binding_mode {
	BEE_UNBOUND,
	BEE_RELAY,
	BEE_ENDPOINT,
};

enum bee_binding_mode bee_dco_socket_state(bool *active, u32 *endpoints);
int bee_dco_socket_set(u32 fd, u32 serial, u32 seconds, bool endpoint,
		       const struct bee_window *windows, unsigned int count);
void bee_dco_data_xmit(struct sk_buff *skb);
int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement, bool add,
			   struct bee_release *release);
void bee_dco_expire_offload(void);
int bee_dco_udp_send(struct sk_buff *skb, const union nf_inet_addr *addr, __be16 port,
		     bool ipv6);

#endif

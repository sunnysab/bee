// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/file.h>
#include <linux/ip.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/netfilter.h>
#include <linux/udp.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/route.h>
#include <net/sock.h>
#include <net/udp.h>
#include <net/udp_tunnel.h>

#include "datapath.h"
#include "device.h"
#include "lease.h"
#include "netlink.h"
#include "offload.h"
#include "socket.h"

#define BEE_UDP_ENCAP_TYPE 255

static DEFINE_MUTEX(bee_socket_lock);
static struct socket __rcu *bee_socket;
static struct bee_binding bindings[BEE_MAX_ENDPOINTS];
static bool bee_mc_loop;
static enum bee_binding_mode bee_mode;

static struct bee_offload *bee_bound(unsigned int slot)
{
	return rcu_dereference_protected(bindings[slot].offload, lockdep_is_held(&bee_socket_lock));
}

enum bee_binding_mode bee_dco_socket_state(bool *active, u32 *endpoints)
{
	enum bee_binding_mode mode;
	unsigned int i, count = 0;

	mutex_lock(&bee_socket_lock);
	mode = bee_mode;
	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		struct bee_offload *offload = bee_bound(i);

		if (offload && bee_offload_active(offload))
			count++;
	}
	*active = count != 0;
	*endpoints = mode == BEE_ENDPOINT ? count : 0;
	mutex_unlock(&bee_socket_lock);
	return mode;
}

static int bee_offload_rcv(struct sock *sk, struct sk_buff *skb)
{
	int result;

	rcu_read_lock_bh();
	result = bee_offload_receive(bindings, skb);
	rcu_read_unlock_bh();
	return result;
}

static int bee_prepare_udp(struct sk_buff *skb, struct dst_entry *dst, unsigned int ip_len)
{
	int err;

	if (dst->dev == bee_dev)
		return -ELOOP;
	err = skb_cow_head(skb, LL_RESERVED_SPACE(dst->dev) + dst->header_len +
			   ip_len + sizeof(struct udphdr));
	if (!err)
		skb->dev = bee_dev;
	return err;
}

static int bee_udp_send4(struct sock *sk, struct sk_buff *skb, __be32 addr, __be16 port)
{
	struct flowi4 fl = {
		.daddr = addr, .saddr = inet_sk(sk)->inet_saddr,
		.fl4_dport = port, .fl4_sport = inet_sk(sk)->inet_sport,
		.flowi4_proto = IPPROTO_UDP,
		.flowi4_oif = READ_ONCE(sk->sk_bound_dev_if),
		.flowi4_mark = READ_ONCE(sk->sk_mark),
	};
	struct rtable *rt;
	int err;

	rt = ip_route_output_flow(sock_net(sk), &fl, sk);
	if (IS_ERR(rt))
		return PTR_ERR(rt);
	err = bee_prepare_udp(skb, &rt->dst, sizeof(struct iphdr));
	if (err) {
		ip_rt_put(rt);
		return err;
	}
	skb->ignore_df = 1;
	udp_tunnel_xmit_skb(rt, sk, skb, fl.saddr, fl.daddr, 0,
			    ip4_dst_hoplimit(&rt->dst), 0, fl.fl4_sport,
			    fl.fl4_dport, false, false, 0);
	return 0;
}

#if IS_ENABLED(CONFIG_IPV6)
static int bee_udp_send6(struct sock *sk, struct sk_buff *skb,
			 const struct in6_addr *addr, __be16 port)
{
	struct flowi6 fl = {
		.daddr = *addr, .saddr = sk->sk_v6_rcv_saddr,
		.fl6_dport = port, .fl6_sport = inet_sk(sk)->inet_sport,
		.flowi6_proto = IPPROTO_UDP,
		.flowi6_oif = READ_ONCE(sk->sk_bound_dev_if),
		.flowi6_mark = READ_ONCE(sk->sk_mark),
	};
	struct dst_entry *dst;
	int err;

	if (!bee_valid_ipv6(&fl.saddr))
		return -EADDRNOTAVAIL;
	dst = ip6_dst_lookup_flow(sock_net(sk), sk, &fl, NULL);
	if (IS_ERR(dst))
		return PTR_ERR(dst);
	err = bee_prepare_udp(skb, dst, sizeof(struct ipv6hdr));
	if (err) {
		dst_release(dst);
		return err;
	}
	udp_tunnel6_xmit_skb(dst, sk, skb, bee_dev, &fl.saddr, &fl.daddr, 0,
			     ip6_dst_hoplimit(dst), 0, fl.fl6_sport, fl.fl6_dport, false, 0);
	return 0;
}
#endif

/* 交给 UDP 隧道后，网络栈接管 skb 和路由。 */
int bee_dco_udp_send(struct sk_buff *skb, const union nf_inet_addr *addr, __be16 port,
		     bool ipv6)
{
	struct socket *sock;
	struct sock *sk;
	int err = -ENOTCONN;

	rcu_read_lock_bh();
	sock = rcu_dereference_bh(bee_socket);
	if (!sock)
		goto out;
	sk = sock->sk;
	if (READ_ONCE(udp_sk(sk)->encap_rcv) != bee_offload_rcv || !inet_sk(sk)->inet_sport)
		goto out;
	if (READ_ONCE(sk->sk_family) != (ipv6 ? AF_INET6 : AF_INET)) {
		err = -EAFNOSUPPORT;
		goto out;
	}
	if (!ipv6)
		err = bee_udp_send4(sk, skb, addr->ip, port);
#if IS_ENABLED(CONFIG_IPV6)
	else
		err = bee_udp_send6(sk, skb, &addr->in6, port);
#endif
out:
	if (err) {
		atomic64_inc(&bee_stats.tx_udp_errors);
		kfree_skb(skb);
	} else {
		atomic64_inc(&bee_stats.tx_udp_sent);
	}
	rcu_read_unlock_bh();
	return err;
}

static void bee_dco_encap_destroy(struct sock *sk)
{
	/* 解绑前持有文件引用，用户关闭 fd 不会触发 socket 销毁。 */
}

void bee_dco_data_xmit(struct sk_buff *skb)
{
	rcu_read_lock_bh();
	if (rcu_access_pointer(bee_socket) && !rcu_access_pointer(bindings[0].offload) &&
	    READ_ONCE(bee_mode) == BEE_RELAY && bee_lease_expired(0)) {
		atomic64_inc(&bee_stats.tx_lease_expired);
		kfree_skb(skb);
	} else {
		bee_offload_xmit(bindings, skb);
	}
	rcu_read_unlock_bh();
}

int bee_dco_socket_set(u32 fd, u32 serial, u32 seconds, bool endpoint,
		       const struct bee_window *windows, unsigned int count)
{
	struct udp_tunnel_sock_cfg cfg = {
		.encap_type = BEE_UDP_ENCAP_TYPE,
		.encap_rcv = bee_offload_rcv,
		.encap_destroy = bee_dco_encap_destroy,
	};
	struct udp_sock *up;
	struct bee_offload *offload;
	struct socket *sock;
	struct sock *sk;
	bool ipv6;
	int err = 0;

	sock = sockfd_lookup(fd, &err);
	if (!sock)
		return err;
	sk = sock->sk;
	if (!sk || sock->type != SOCK_DGRAM || sk->sk_protocol != IPPROTO_UDP ||
	    sock_net(sk) != &init_net) {
		err = -EINVAL;
		goto out_put;
	}
	mutex_lock(&bee_socket_lock);
	if (rcu_access_pointer(bee_socket)) {
		err = -EBUSY;
		goto out_unlock;
	}
	ipv6 = sk->sk_family == AF_INET6;
	if (sk->sk_family != AF_INET && !(IS_ENABLED(CONFIG_IPV6) && ipv6)) {
		err = -EAFNOSUPPORT;
		goto out_unlock;
	}
#if IS_ENABLED(CONFIG_IPV6)
	if (ipv6 && !bee_valid_ipv6(&sk->sk_v6_rcv_saddr)) {
		err = -EADDRNOTAVAIL;
		goto out_unlock;
	}
#endif
	if (!inet_sk(sk)->inet_sport) {
		err = -EINVAL;
		goto out_unlock;
	}
	offload = bee_offload_create(serial, endpoint, ipv6, NULL, windows, count);
	if (IS_ERR(offload)) {
		err = PTR_ERR(offload);
		goto out_unlock;
	}
	lock_sock(sk);
	up = udp_sk(sk);
	if (sk->sk_family != (ipv6 ? AF_INET6 : AF_INET)) {
		err = -EAFNOSUPPORT;
	} else if (rcu_access_pointer(sk->sk_user_data) || up->encap_type ||
	    up->encap_rcv || up->encap_destroy || up->encap_err_rcv ||
	    up->encap_err_lookup || up->gro_receive || up->gro_complete) {
		err = -EBUSY;
	} else if (!try_module_get(THIS_MODULE)) {
		err = -ENODEV;
	} else if ((err = bee_offload_start(offload, 0, seconds))) {
		module_put(THIS_MODULE);
	} else {
		bee_mc_loop = inet_test_bit(MC_LOOP, sk);
		cfg.sk_user_data = sock;
		bindings[0].serial = serial;
		WRITE_ONCE(bee_mode, endpoint ? BEE_ENDPOINT : BEE_RELAY);
		rcu_assign_pointer(bindings[0].offload, offload);
		setup_udp_tunnel_sock(sock_net(sk), sk, &cfg);
		rcu_assign_pointer(bee_socket, sock);
	}
	release_sock(sk);
	if (err)
		bee_offload_free(offload, false);
out_unlock:
	mutex_unlock(&bee_socket_lock);
	if (!err)
		return 0;
out_put:
	sockfd_put(sock);
	return err;
}

static int bee_socket_detach(struct socket *sock, struct bee_window *windows)
{
	struct bee_offload *removed[BEE_MAX_ENDPOINTS];
	unsigned int i;
	struct sock *sk;
	int err = 0;

	lockdep_assert_held(&bee_socket_lock);
	WRITE_ONCE(bee_mode, BEE_UNBOUND);
	RCU_INIT_POINTER(bee_socket, NULL);
	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		removed[i] = bee_bound(i);
		bindings[i].serial = 0;
		RCU_INIT_POINTER(bindings[i].offload, NULL);
	}
	sk = sock->sk;
	lock_sock(sk);
	WRITE_ONCE(udp_sk(sk)->encap_type, 0);
	WRITE_ONCE(udp_sk(sk)->encap_rcv, NULL);
	WRITE_ONCE(udp_sk(sk)->encap_destroy, NULL);
	rcu_assign_sk_user_data(sk, NULL);
	if (bee_mc_loop)
		inet_set_bit(MC_LOOP, sk);
	else
		inet_clear_bit(MC_LOOP, sk);
	inet_dec_convert_csum(sk);
	release_sock(sk);
	synchronize_net();
	if (windows) {
		if (bee_offload_active(removed[0]))
			bee_offload_export(removed[0], windows);
		else
			err = -ETIME;
	}
	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		bee_lease_clear(i);
		bee_offload_free(removed[i], true);
	}
	sockfd_put(sock);
	module_put(THIS_MODULE);
	return err;
}

/* 槽位复用前等待收发完成，旧会话不会读到新租约或占用新会话的重组额度。 */
static void bee_remove_binding(struct socket *sock, unsigned int slot)
{
	struct bee_offload *offload = bee_bound(slot);
	unsigned int i;

	if (bee_mode == BEE_ENDPOINT) {
		for (i = 0; i < ARRAY_SIZE(bindings); i++)
			if (i != slot && bee_bound(i))
				break;
		if (i == ARRAY_SIZE(bindings)) {
			bee_socket_detach(sock, NULL);
			return;
		}
		bindings[slot].serial = 0;
	}
	/* 失效的中继保留序列号和 socket，等待显式解绑。 */
	RCU_INIT_POINTER(bindings[slot].offload, NULL);
	synchronize_net();
	bee_lease_clear(slot);
	bee_offload_free(offload, true);
}

void bee_dco_expire_offload(void)
{
	struct socket *sock;
	unsigned int i;

	mutex_lock(&bee_socket_lock);
	sock = rcu_dereference_protected(bee_socket, lockdep_is_held(&bee_socket_lock));
	if (!sock)
		goto out;
	if (READ_ONCE(udp_sk(sock->sk)->encap_rcv) == bee_offload_rcv &&
	    file_count(sock->file) == 1) {
		bee_socket_detach(sock, NULL);
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		struct bee_offload *offload = bee_bound(i);

		if (offload && !bee_offload_active(offload)) {
			bee_remove_binding(sock, i);
			if (bee_mode == BEE_UNBOUND)
				break;
		}
	}
out:
	mutex_unlock(&bee_socket_lock);
}

static bool bee_binding_conflicts(struct bee_offload *next, struct bee_offload *old)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		struct bee_offload *entry = bee_bound(i);

		if (entry && entry != old && bee_offload_conflicts(entry, next))
			return true;
	}
	return false;
}

static int bee_add_endpoint(struct socket *sock, struct bee_offload *anchor, u32 serial, u32 seconds)
{
	struct bee_offload *next;
	unsigned int i, slot = ARRAY_SIZE(bindings);
	int err;

	for (i = 0; i < ARRAY_SIZE(bindings); i++) {
		if (bindings[i].serial == serial)
			return -EEXIST;
		if (!bee_bound(i))
			slot = i;
	}
	if (slot == ARRAY_SIZE(bindings))
		return -ENOSPC;
	next = bee_offload_create(serial, true, sock->sk->sk_family == AF_INET6, NULL, NULL, 0);
	if (IS_ERR(next))
		return PTR_ERR(next);
	if (bee_binding_conflicts(next, NULL)) {
		err = -EEXIST;
		goto fail;
	}
	if (!bee_offload_active(anchor)) {
		err = -ETIME;
		goto fail;
	}
	err = bee_offload_start(next, slot, seconds);
	if (err)
		goto fail;
	bindings[slot].serial = serial;
	rcu_assign_pointer(bindings[slot].offload, next);
	return 0;
fail:
	bee_offload_free(next, false);
	return err;
}

int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement, u8 cmd,
			   struct bee_release *release)
{
	struct socket *sock, *expected;
	struct bee_offload *offload;
	unsigned int slot;
	int err = 0;

	expected = sockfd_lookup(fd, &err);
	if (!expected)
		return err;
	mutex_lock(&bee_socket_lock);
	sock = rcu_dereference_protected(bee_socket, lockdep_is_held(&bee_socket_lock));
	for (slot = 0; slot < ARRAY_SIZE(bindings); slot++)
		if (bindings[slot].serial == serial)
			break;
	if (slot == ARRAY_SIZE(bindings) || expected != sock) {
		err = -ESTALE;
		goto out;
	}
	offload = bee_bound(slot);
	if (((cmd == BEE_DCO_CMD_ENDPOINT_ADD || cmd == BEE_DCO_CMD_ENDPOINT_REPLACE) &&
	     bee_mode != BEE_ENDPOINT) ||
	    ((release || cmd == BEE_DCO_CMD_RELAY_REPLACE) && bee_mode != BEE_RELAY))
		err = -EINVAL;
	else if ((seconds || release) && (!offload || !bee_offload_active(offload)))
		err = -ETIME;
	else if (cmd == BEE_DCO_CMD_ENDPOINT_ADD)
		err = bee_add_endpoint(sock, offload, replacement, seconds);
	else if (release) {
		struct bee_window *windows;

		windows = bee_reserve_windows(release, bee_offload_window_bytes(offload));
		err = IS_ERR(windows) ? PTR_ERR(windows) : bee_socket_detach(sock, windows);
	} else if (replacement) {
		struct bee_offload *next;

		next = bee_offload_create(replacement, bee_mode == BEE_ENDPOINT,
					  sock->sk->sk_family == AF_INET6,
					  offload, NULL, 0);

		if (IS_ERR(next)) {
			err = PTR_ERR(next);
			goto out;
		}
		err = bee_mode == BEE_ENDPOINT && bee_binding_conflicts(next, offload) ?
			-EEXIST : bee_offload_replace(offload, next, seconds);
		if (err) {
			bee_offload_free(next, false);
		} else {
			bindings[slot].serial = replacement;
			rcu_assign_pointer(bindings[slot].offload, next);
			synchronize_net();
			bee_offload_free(offload, true);
		}
	} else if (seconds)
		err = bee_lease_set(slot, seconds, true);
	else if (bee_mode == BEE_ENDPOINT)
		bee_remove_binding(sock, slot);
	else
		bee_socket_detach(sock, NULL);
out:
	mutex_unlock(&bee_socket_lock);
	sockfd_put(expected);
	return err;
}

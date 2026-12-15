// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/file.h>
#include <linux/ip.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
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
static struct bee_offload __rcu *bee_active_offload;
static u32 bee_binding_serial;
static bool bee_mc_loop;
static enum bee_binding_mode bee_mode;

enum bee_binding_mode bee_dco_socket_state(bool *active)
{
	struct bee_offload *offload;
	enum bee_binding_mode mode;

	mutex_lock(&bee_socket_lock);
	mode = bee_mode;
	offload = rcu_dereference_protected(bee_active_offload, lockdep_is_held(&bee_socket_lock));
	*active = offload && bee_offload_active(offload);
	mutex_unlock(&bee_socket_lock);
	return mode;
}

static int bee_offload_rcv(struct sock *sk, struct sk_buff *skb)
{
	int result;

	rcu_read_lock_bh();
	result = bee_offload_receive(rcu_dereference_bh(bee_active_offload), skb);
	rcu_read_unlock_bh();
	return result;
}

/* 接管 skb；udp_tunnel_xmit_skb 调用后由网络栈接管 skb 和路由。 */
int bee_dco_udp_send(struct sk_buff *skb, __be32 addr, __be16 port)
{
	struct flowi4 fl = { .daddr = addr, .fl4_dport = port,
			     .flowi4_proto = IPPROTO_UDP };
	struct socket *sock;
	struct rtable *rt;
	struct sock *sk;
	int err = -ENOTCONN;

	rcu_read_lock_bh();
	sock = rcu_dereference_bh(bee_socket);
	if (!sock)
		goto fail;
	sk = sock->sk;
	if (READ_ONCE(udp_sk(sk)->encap_rcv) != bee_offload_rcv)
		goto fail;
	if (sk->sk_family != AF_INET || !inet_sk(sk)->inet_sport)
		goto fail;
	fl.saddr = inet_sk(sk)->inet_saddr;
	fl.fl4_sport = inet_sk(sk)->inet_sport;
	fl.flowi4_oif = sk->sk_bound_dev_if;
	fl.flowi4_mark = sk->sk_mark;
	rt = ip_route_output_flow(sock_net(sk), &fl, sk);
	if (IS_ERR(rt)) {
		err = PTR_ERR(rt);
		goto fail;
	}
	if (rt->dst.dev == bee_dev) {
		err = -ELOOP;
		goto put_route;
	}
	err = skb_cow_head(skb, LL_RESERVED_SPACE(rt->dst.dev) +
			   sizeof(struct iphdr) + sizeof(struct udphdr));
	if (err)
		goto put_route;
	skb->dev = bee_dev;
	skb->ignore_df = 1;
	udp_tunnel_xmit_skb(rt, sk, skb, fl.saddr, fl.daddr, 0,
			    ip4_dst_hoplimit(&rt->dst), 0, fl.fl4_sport,
			    fl.fl4_dport, false, false, 0);
	atomic64_inc(&bee_stats.tx_udp_sent);
	rcu_read_unlock_bh();
	return 0;
put_route:
	ip_rt_put(rt);
fail:
	atomic64_inc(&bee_stats.tx_udp_errors);
	rcu_read_unlock_bh();
	kfree_skb(skb);
	return err;
}

static void bee_dco_encap_destroy(struct sock *sk)
{
	/* 解绑前持有文件引用，用户关闭 fd 不会触发 socket 销毁。 */
}

void bee_dco_data_xmit(struct sk_buff *skb)
{
	struct bee_offload *offload;

	rcu_read_lock_bh();
	offload = rcu_dereference_bh(bee_active_offload);
	if (offload) {
		bee_endpoint_xmit(offload, skb);
	} else {
		if (rcu_access_pointer(bee_socket) && bee_lease_expired())
			atomic64_inc(&bee_stats.tx_lease_expired);
		else
			atomic64_inc(&bee_stats.tx_no_route);
		kfree_skb(skb);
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
	if (sk->sk_family != AF_INET || !inet_sk(sk)->inet_sport) {
		err = -EINVAL;
		goto out_unlock;
	}
	offload = bee_offload_create(serial, endpoint, NULL, windows, count);
	if (IS_ERR(offload)) {
		err = PTR_ERR(offload);
		goto out_unlock;
	}
	lock_sock(sk);
	up = udp_sk(sk);
	if (rcu_access_pointer(sk->sk_user_data) || up->encap_type ||
	    up->encap_rcv || up->encap_destroy || up->encap_err_rcv ||
	    up->encap_err_lookup || up->gro_receive || up->gro_complete) {
		err = -EBUSY;
	} else if (!try_module_get(THIS_MODULE)) {
		err = -ENODEV;
	} else {
		bee_mc_loop = inet_test_bit(MC_LOOP, sk);
		cfg.sk_user_data = sock;
		bee_binding_serial = serial;
		bee_mode = endpoint ? BEE_ENDPOINT : BEE_RELAY;
		bee_offload_start(offload, seconds);
		rcu_assign_pointer(bee_active_offload, offload);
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
	struct bee_offload *offload;
	struct sock *sk;
	int err = 0;

	lockdep_assert_held(&bee_socket_lock);
	bee_binding_serial = 0;
	bee_mode = BEE_UNBOUND;
	RCU_INIT_POINTER(bee_socket, NULL);
	offload = rcu_replace_pointer(bee_active_offload, NULL, lockdep_is_held(&bee_socket_lock));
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
		if (bee_offload_active(offload))
			bee_offload_export(offload, windows);
		else
			err = -ETIME;
	}
	bee_offload_free(offload, true);
	sockfd_put(sock);
	module_put(THIS_MODULE);
	return err;
}

void bee_dco_expire_offload(void)
{
	struct bee_offload *offload;
	struct socket *sock;

	mutex_lock(&bee_socket_lock);
	sock = rcu_dereference_protected(bee_socket, lockdep_is_held(&bee_socket_lock));
	offload = rcu_dereference_protected(bee_active_offload, lockdep_is_held(&bee_socket_lock));
	if (sock && READ_ONCE(udp_sk(sock->sk)->encap_rcv) == bee_offload_rcv &&
	    file_count(sock->file) == 1) {
		bee_socket_detach(sock, NULL);
	} else if (offload && !bee_offload_active(offload)) {
		RCU_INIT_POINTER(bee_active_offload, NULL);
		synchronize_net();
		bee_offload_free(offload, true);
	}
	mutex_unlock(&bee_socket_lock);
}

int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement,
			   struct bee_release *release)
{
	struct socket *sock, *expected;
	struct bee_offload *offload;
	int err = 0;

	expected = sockfd_lookup(fd, &err);
	if (!expected)
		return err;
	mutex_lock(&bee_socket_lock);
	sock = rcu_dereference_protected(bee_socket, lockdep_is_held(&bee_socket_lock));
	offload = rcu_dereference_protected(bee_active_offload, lockdep_is_held(&bee_socket_lock));
	if (serial != bee_binding_serial || expected != sock)
		err = -ESTALE;
	else if (release && bee_mode != BEE_RELAY)
		err = -EINVAL;
	else if ((seconds || release) && (!offload || !bee_offload_active(offload)))
		err = -ETIME;
	else if (release) {
		struct bee_window *windows;

		windows = bee_reserve_windows(release, bee_offload_window_bytes(offload));
		err = IS_ERR(windows) ? PTR_ERR(windows) : bee_socket_detach(sock, windows);
	} else if (replacement) {
		struct bee_offload *next = bee_offload_create(replacement, false, offload, NULL, 0);

		if (IS_ERR(next)) {
			err = PTR_ERR(next);
		} else if ((err = bee_offload_replace(offload, next, seconds))) {
			bee_offload_free(next, false);
		} else {
			bee_binding_serial = replacement;
			rcu_assign_pointer(bee_active_offload, next);
			synchronize_net();
			bee_offload_free(offload, true);
		}
	} else if (seconds)
		err = bee_lease_set(seconds, true);
	else
		bee_socket_detach(sock, NULL);
	mutex_unlock(&bee_socket_lock);
	sockfd_put(expected);
	return err;
}

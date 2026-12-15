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
#define BEE_DCO_MAGIC "BEED"

static DEFINE_MUTEX(bee_socket_lock);
static struct socket __rcu *bee_socket;
static struct bee_offload __rcu *bee_active_offload;
static u32 bee_binding_serial;
static bool bee_mc_loop;
static int bee_dco_encap_rcv(struct sock *sk, struct sk_buff *skb);

static int bee_offload_rcv(struct sock *sk, struct sk_buff *skb)
{
	int result;

	rcu_read_lock_bh();
	result = bee_offload_receive(rcu_dereference_bh(bee_active_offload), skb);
	rcu_read_unlock_bh();
	return result;
}

/* 接管 skb；udp_tunnel_xmit_skb 调用后由网络栈接管 skb 和路由。 */
int bee_dco_udp_send(struct sk_buff *skb, bool offload,
		     __be32 addr, __be16 port)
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
	if (READ_ONCE(udp_sk(sk)->encap_rcv) != (offload ? bee_offload_rcv : bee_dco_encap_rcv))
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
			   sizeof(struct iphdr) + sizeof(struct udphdr) + 4);
	if (err)
		goto put_route;
	skb->dev = bee_dev;
	if (!offload)
		memcpy(skb_push(skb, 4), BEE_DCO_MAGIC, 4);
	skb->ignore_df = 1;
	udp_tunnel_xmit_skb(rt, sk, skb, fl.saddr, fl.daddr, 0,
			    ip4_dst_hoplimit(&rt->dst), 0, fl.fl4_sport,
			    fl.fl4_dport, false, false, 0);
	rcu_read_unlock_bh();
	return 0;
put_route:
	ip_rt_put(rt);
fail:
	rcu_read_unlock_bh();
	kfree_skb(skb);
	return err;
}

static int bee_dco_encap_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct bee_dco_hdr hdrbuf, *hdr;
	__be32 addr;
	__be16 port;
	char magic[4], *p;

	p = skb_header_pointer(skb, sizeof(struct udphdr), sizeof(magic), magic);
	if (!p || memcmp(p, BEE_DCO_MAGIC, sizeof(magic)))
		return 1;
	hdr = skb_header_pointer(skb, sizeof(struct udphdr) + sizeof(magic),
				 sizeof(hdrbuf), &hdrbuf);
	if (!hdr || skb->protocol != htons(ETH_P_IP) ||
	    !bee_peer_endpoint(ntohl(hdr->peer_id), &addr, &port) ||
	    addr != ip_hdr(skb)->saddr || port != udp_hdr(skb)->source) {
		/* 明文 peer_id 和源地址检查不能提供身份认证。 */
		atomic64_inc(&bee_stats.rx_bad_source);
		kfree_skb(skb);
		return 0;
	}
	if (!pskb_may_pull(skb, sizeof(struct udphdr) + sizeof(magic))) {
		kfree_skb(skb);
		return 0;
	}
	skb_pull(skb, sizeof(struct udphdr) + sizeof(magic));
	skb_scrub_packet(skb, false);
	skb->ip_summed = CHECKSUM_NONE;
	bee_dco_deencapsulate(skb);
	return 0;
}

static void bee_dco_encap_destroy(struct sock *sk)
{
	/* 解绑前持有文件引用，用户关闭 fd 不会触发 socket 销毁。 */
}

bool bee_dco_data_xmit(struct sk_buff *skb)
{
	struct bee_offload *offload;
	struct socket *sock;
	bool handled = true;

	rcu_read_lock_bh();
	sock = rcu_dereference_bh(bee_socket);
	offload = rcu_dereference_bh(bee_active_offload);
	if (offload)
		bee_endpoint_xmit(offload, skb);
	else if (sock && READ_ONCE(udp_sk(sock->sk)->encap_rcv) == bee_offload_rcv)
		kfree_skb(skb);
	else
		handled = false;
	rcu_read_unlock_bh();
	return handled;
}

int bee_dco_socket_set(u32 fd, u32 serial, u32 seconds, bool endpoint)
{
	struct udp_tunnel_sock_cfg cfg = {
		.encap_type = BEE_UDP_ENCAP_TYPE,
		.encap_rcv = bee_dco_encap_rcv,
		.encap_destroy = bee_dco_encap_destroy,
	};
	struct udp_sock *up;
	struct bee_offload *offload = NULL;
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
	if (serial) {
		if (sk->sk_family != AF_INET || !inet_sk(sk)->inet_sport) {
			err = -EINVAL;
			goto out_unlock;
		}
		offload = bee_offload_create(serial, endpoint, NULL);
		if (IS_ERR(offload)) {
			err = PTR_ERR(offload);
			goto out_unlock;
		}
		cfg.encap_rcv = bee_offload_rcv;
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
		if (offload)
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

static void bee_socket_detach(struct socket *sock)
{
	struct bee_offload *offload;
	struct sock *sk;

	lockdep_assert_held(&bee_socket_lock);
	bee_binding_serial = 0;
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
	bee_offload_free(offload, true);
	sockfd_put(sock);
	module_put(THIS_MODULE);
}

bool bee_dco_offload_bound(void)
{
	struct socket *sock;
	bool bound;

	rcu_read_lock();
	sock = rcu_dereference(bee_socket);
	bound = sock && READ_ONCE(udp_sk(sock->sk)->encap_rcv) == bee_offload_rcv;
	rcu_read_unlock();
	return bound;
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
		bee_socket_detach(sock);
	} else if (offload && !bee_offload_active(offload)) {
		RCU_INIT_POINTER(bee_active_offload, NULL);
		synchronize_net();
		bee_offload_free(offload, true);
	}
	mutex_unlock(&bee_socket_lock);
}

int bee_dco_socket_control(int fd, u32 serial, u32 seconds, u32 replacement)
{
	struct socket *sock, *expected = NULL;
	struct bee_offload *offload;
	int err = 0;

	if (fd >= 0) {
		expected = sockfd_lookup(fd, &err);
		if (!expected)
			return err;
	}
	mutex_lock(&bee_socket_lock);
	sock = rcu_dereference_protected(bee_socket, lockdep_is_held(&bee_socket_lock));
	offload = rcu_dereference_protected(bee_active_offload, lockdep_is_held(&bee_socket_lock));
	if (serial != bee_binding_serial || (serial && expected != sock))
		err = -ESTALE;
	else if (seconds && serial && (!offload || !bee_offload_active(offload)))
		err = -ETIME;
	else if (replacement) {
		struct bee_offload *next = bee_offload_create(replacement, false, offload);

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
		err = bee_lease_set(seconds, serial != 0);
	else if (sock)
		bee_socket_detach(sock);
	else
		err = -ENOENT;
	mutex_unlock(&bee_socket_lock);
	if (expected)
		sockfd_put(expected);
	return err;
}

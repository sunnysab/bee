// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/file.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/udp.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/udp.h>
#include <net/udp_tunnel.h>

#include "datapath.h"
#include "socket.h"

/* UDP 封装类型只用于标识已设置的回调；255 不与内核现有类型重合。 */
#define BEE_UDP_ENCAP_TYPE 255
#define BEE_DCO_MAGIC "BEED"

static DEFINE_MUTEX(bee_socket_lock);
static struct socket *bee_socket;
static bool bee_mc_loop;

static int bee_dco_encap_rcv(struct sock *sk, struct sk_buff *skb)
{
	char magic[4], *p;

	p = skb_header_pointer(skb, sizeof(struct udphdr), sizeof(magic), magic);
	if (!p || memcmp(p, BEE_DCO_MAGIC, sizeof(magic)))
		return 1;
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

int bee_dco_socket_set(u32 fd)
{
	struct udp_tunnel_sock_cfg cfg = {
		.encap_type = BEE_UDP_ENCAP_TYPE,
		.encap_rcv = bee_dco_encap_rcv,
		.encap_destroy = bee_dco_encap_destroy,
	};
	struct udp_sock *up;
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
	if (bee_socket) {
		err = -EBUSY;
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
		setup_udp_tunnel_sock(sock_net(sk), sk, &cfg);
		bee_socket = sock;
	}
	release_sock(sk);
out_unlock:
	mutex_unlock(&bee_socket_lock);
	if (!err)
		return 0;
out_put:
	sockfd_put(sock);
	return err;
}

int bee_dco_socket_clear(void)
{
	struct socket *sock;
	struct sock *sk;

	mutex_lock(&bee_socket_lock);
	sock = bee_socket;
	if (!sock) {
		mutex_unlock(&bee_socket_lock);
		return -ENOENT;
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
	bee_socket = NULL;
	synchronize_net();
	sockfd_put(sock);
	module_put(THIS_MODULE);
	mutex_unlock(&bee_socket_lock);
	return 0;
}

// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/module.h>
#include <linux/netdevice.h>
#include <net/genetlink.h>

#include "device.h"
#include "netlink.h"
#include "lease.h"

struct net_device *bee_dev;

static int __init bee_dco_init(void)
{
	int err;

	bee_dev = alloc_netdev(0, "bee0", NET_NAME_UNKNOWN, bee_dev_setup);
	if (!bee_dev)
		return -ENOMEM;

	err = register_netdev(bee_dev);
	if (err)
		goto free_dev;

	err = genl_register_family(&bee_dco_family);
	if (err)
		goto unregister_dev;

	return 0;

unregister_dev:
	unregister_netdev(bee_dev);
free_dev:
	free_netdev(bee_dev);
	return err;
}

static void __exit bee_dco_exit(void)
{
	genl_unregister_family(&bee_dco_family);
	bee_lease_stop();
	unregister_netdev(bee_dev);
	free_netdev(bee_dev);
}

module_init(bee_dco_init);
module_exit(bee_dco_exit);

MODULE_DESCRIPTION("Bee DCO 三层虚拟网卡与能力查询");
MODULE_LICENSE("GPL");
MODULE_ALIAS("net-pf-16-proto-16-family-bee_dco");

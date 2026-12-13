// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/module.h>
#include <net/genetlink.h>

#include "netlink.h"

static int bee_caps_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = genlmsg_new(nla_total_size(sizeof(u32)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;

	hdr = genlmsg_put_reply(reply, info, &bee_dco_family, 0,
				BEE_DCO_CMD_CAPS_GET);
	if (!hdr || nla_put_u32(reply, BEE_DCO_A_FEATURES, 0)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}

	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static const struct genl_small_ops bee_dco_ops[] = {
	{
		.cmd = BEE_DCO_CMD_CAPS_GET,
		.doit = bee_caps_get,
	},
};

struct genl_family bee_dco_family = {
	.name = "bee_dco",
	.version = 1,
	.module = THIS_MODULE,
	.small_ops = bee_dco_ops,
	.n_small_ops = ARRAY_SIZE(bee_dco_ops),
};

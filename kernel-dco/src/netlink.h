/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_NETLINK_H
#define BEE_DCO_NETLINK_H

enum bee_dco_cmd {
	BEE_DCO_CMD_CAPS_GET = 1,
};

enum bee_dco_attr {
	BEE_DCO_A_FEATURES = 1,
};

extern struct genl_family bee_dco_family;

#endif

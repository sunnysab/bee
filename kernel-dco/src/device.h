/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_DEVICE_H
#define BEE_DCO_DEVICE_H

struct net_device;
extern struct net_device *bee_dev;

void bee_dev_setup(struct net_device *dev);

#endif

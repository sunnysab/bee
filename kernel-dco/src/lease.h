/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BEE_DCO_LEASE_H
#define BEE_DCO_LEASE_H

#include <linux/types.h>

struct bee_dco_lease_snapshot {
	bool active;
	u32 seconds;
	u32 remaining_ms;
	u64 expirations;
};

int bee_lease_set(u32 seconds, bool renew);
void bee_lease_renew(void);
bool bee_lease_expired(void);
void bee_lease_get(struct bee_dco_lease_snapshot *snapshot);
void bee_lease_stop(void);

#endif

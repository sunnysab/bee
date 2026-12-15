// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/jiffies.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "lease.h"
#include "socket.h"

struct bee_dco_lease {
	unsigned long expires;
	u32 seconds;
	bool active;
	bool expired;
};

static struct bee_dco_lease leases[BEE_MAX_ENDPOINTS];
static unsigned int latest;
static u64 expirations;
static DEFINE_SPINLOCK(lease_lock);
static bool stopping;

/* 调用者持有 lease_lock，保证每次过期只计数一次。 */
static bool check_expired(struct bee_dco_lease *lease, unsigned long now)
{
	if (lease->active && !lease->expired && time_after_eq(now, lease->expires)) {
		lease->expired = true;
		expirations++;
	}
	return lease->active && lease->expired;
}

static void lease_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(lease_work, lease_work_fn);

static void lease_work_fn(struct work_struct *work)
{
	unsigned int i;

	spin_lock_bh(&lease_lock);
	for (i = 0; i < ARRAY_SIZE(leases); i++)
		check_expired(&leases[i], jiffies);
	if (!stopping)
		schedule_delayed_work(&lease_work, HZ);
	spin_unlock_bh(&lease_lock);
	bee_dco_expire_offload();
}

int bee_lease_set(unsigned int slot, u32 seconds, bool renew)
{
	struct bee_dco_lease *lease = &leases[slot];
	unsigned long now;

	spin_lock_bh(&lease_lock);
	now = jiffies;
	if (check_expired(lease, now) && renew) {
		spin_unlock_bh(&lease_lock);
		return -ETIME;
	}
	latest = slot;
	lease->seconds = seconds;
	lease->expires = now + seconds * HZ;
	lease->expired = false;
	lease->active = true;
	if (!stopping)
		schedule_delayed_work(&lease_work, HZ);
	spin_unlock_bh(&lease_lock);
	return 0;
}

bool bee_lease_expired(unsigned int slot)
{
	bool expired;

	spin_lock_bh(&lease_lock);
	expired = check_expired(&leases[slot], jiffies);
	spin_unlock_bh(&lease_lock);
	return expired;
}

void bee_lease_clear(unsigned int slot)
{
	spin_lock_bh(&lease_lock);
	check_expired(&leases[slot], jiffies);
	leases[slot].active = false;
	spin_unlock_bh(&lease_lock);
}

void bee_lease_get(struct bee_dco_lease_snapshot *snapshot)
{
	struct bee_dco_lease *lease;
	unsigned long now;

	spin_lock_bh(&lease_lock);
	lease = &leases[latest];
	now = jiffies;
	check_expired(lease, now);
	snapshot->active = lease->active;
	snapshot->seconds = lease->seconds;
	snapshot->remaining_ms = lease->active && !lease->expired ?
		jiffies_to_msecs(lease->expires - now) : 0;
	snapshot->expirations = expirations;
	spin_unlock_bh(&lease_lock);
}

void bee_lease_stop(void)
{
	spin_lock_bh(&lease_lock);
	stopping = true;
	spin_unlock_bh(&lease_lock);
	cancel_delayed_work_sync(&lease_work);
}

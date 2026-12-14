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
	u64 expirations;
};

static struct bee_dco_lease lease;
static DEFINE_SPINLOCK(lease_lock);
static bool stopping;

/* 调用者持有 lease_lock，保证每次过期只计数一次。 */
static bool check_expired(unsigned long now)
{
	if (lease.active && !lease.expired && time_after_eq(now, lease.expires)) {
		lease.expired = true;
		lease.expirations++;
	}
	return lease.active && lease.expired;
}

static void lease_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(lease_work, lease_work_fn);

static void lease_work_fn(struct work_struct *work)
{
	spin_lock_bh(&lease_lock);
	check_expired(jiffies);
	if (!stopping)
		schedule_delayed_work(&lease_work, HZ);
	spin_unlock_bh(&lease_lock);
	bee_dco_expire_offload();
}

int bee_lease_set(u32 seconds, bool renew)
{
	unsigned long now;

	spin_lock_bh(&lease_lock);
	now = jiffies;
	if (check_expired(now) && renew) {
		spin_unlock_bh(&lease_lock);
		return -ETIME;
	}
	lease.seconds = seconds;
	lease.expires = now + seconds * HZ;
	lease.expired = false;
	lease.active = true;
	if (!stopping)
		schedule_delayed_work(&lease_work, HZ);
	spin_unlock_bh(&lease_lock);
	return 0;
}

void bee_lease_renew(void)
{
	unsigned long now;

	spin_lock_bh(&lease_lock);
	now = jiffies;
	check_expired(now);
	if (lease.active) {
		lease.expires = now + lease.seconds * HZ;
		lease.expired = false;
	}
	spin_unlock_bh(&lease_lock);
}

bool bee_lease_expired(void)
{
	bool expired;

	spin_lock_bh(&lease_lock);
	expired = check_expired(jiffies);
	spin_unlock_bh(&lease_lock);
	return expired;
}

void bee_lease_get(struct bee_dco_lease_snapshot *snapshot)
{
	unsigned long now;

	spin_lock_bh(&lease_lock);
	now = jiffies;
	check_expired(now);
	snapshot->active = lease.active;
	snapshot->seconds = lease.seconds;
	snapshot->remaining_ms = lease.active && !lease.expired ?
		jiffies_to_msecs(lease.expires - now) : 0;
	snapshot->expirations = lease.expirations;
	spin_unlock_bh(&lease_lock);
}

void bee_lease_stop(void)
{
	spin_lock_bh(&lease_lock);
	stopping = true;
	spin_unlock_bh(&lease_lock);
	cancel_delayed_work_sync(&lease_work);
}

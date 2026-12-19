//! 仅在认证和重放检查通过后计入。位 i 表示比最高序号小 i 的待确认缺口。
#[derive(Default)]
pub(super) struct Gaps {
    highest: u64,
    pending: u64,
    previous: u64,
    expired: u32,
}

impl Gaps {
    pub(super) fn observe(&mut self, counter: u64) {
        if counter <= self.highest {
            let age = self.highest - counter;
            if age < 64 {
                self.pending &= !(1 << age);
                self.previous &= !(1 << age);
            }
            return;
        }
        let advance = counter - self.highest;
        self.highest = counter;
        if advance == 1 && self.pending == 0 {
            return;
        }
        // 大跨度跳号也只做常数次运算，不为每个缺包分配状态。
        let missing = u64::from(self.pending.count_ones()) + advance - 1;
        if advance >= 64 {
            self.pending = !1;
            self.previous = 0;
        } else {
            self.pending = (self.pending << advance) | ((1 << advance) - 2);
            self.previous <<= advance;
        }
        let expired = missing - u64::from(self.pending.count_ones());
        self.expired = self
            .expired
            .saturating_add(u32::try_from(expired).unwrap_or(u32::MAX));
    }

    pub(super) fn report(&mut self) -> u32 {
        // 一个完整反馈周期内允许补到；已报告的缺口不再重复计数。
        let confirmed = self.pending & self.previous;
        self.pending &= !confirmed;
        self.previous = self.pending;
        std::mem::take(&mut self.expired).saturating_add(confirmed.count_ones())
    }
}

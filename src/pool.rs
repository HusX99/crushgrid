use std::sync::{Arc, Condvar, Mutex};

struct BudgetInner {
    state: Mutex<(usize, bool, usize)>,
    cvar: Condvar,
    #[cfg(test)]
    waiter_cvar: Condvar,
    max_bytes: usize,
}

/// Outcome of a bounded, connection-abortable budget acquisition.
pub enum BudgetAcquireOutcome {
    Acquired(BudgetGuard),
    Cancelled,
    Aborted,
    TimedOut,
}

/// Memory-budget semaphore coordinating in-flight slab buffers against the user's `--mem` limit.
///
/// Enforcement semantics vary by operation:
/// - [`ByteBudget::try_acquire`] strictly enforces the configured `max_bytes` hard cap
///   (`used + bytes <= max_bytes`).
/// - Blocking [`ByteBudget::acquire`] and [`ByteBudget::acquire_additional`] allow a single
///   oversized reservation when no other task holds memory to guarantee forward progress; callers
///   that require a hard admission cap must perform a separate size check before calling them.
/// - [`ByteBudget::reserve_unblocking`] charges already-produced bytes immediately without blocking
///   and may temporarily exceed `max_bytes` while other guards remain held so subsequent blocking
///   acquisitions backpressure until outputs drain.
///
/// Wakes/aborts blocked waiters cleanly when cancelled on fatal worker failure.
#[derive(Clone)]
pub struct ByteBudget {
    inner: Arc<BudgetInner>,
}

impl ByteBudget {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(BudgetInner {
                state: Mutex::new((0, false, 0)),
                cvar: Condvar::new(),
                #[cfg(test)]
                waiter_cvar: Condvar::new(),
                max_bytes: max_bytes.max(1),
            }),
        }
    }

    fn acquire_with_held(&self, bytes: usize, held_bytes: usize) -> Option<BudgetGuard> {
        let mut st = self.inner.state.lock().unwrap();
        // Wait until used + bytes <= max_bytes, no other task holds memory (guaranteeing forward progress), or cancelled.
        while !st.1 && st.0 > held_bytes && st.0.saturating_add(bytes) > self.inner.max_bytes {
            st.2 += 1;
            #[cfg(test)]
            self.inner.waiter_cvar.notify_all();
            st = self.inner.cvar.wait(st).unwrap();
            st.2 = st.2.saturating_sub(1);
        }
        if st.1 {
            return None;
        }
        st.0 = st.0.saturating_add(bytes);
        Some(BudgetGuard {
            budget: self.clone(),
            bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn wait_until_waiting(
        &self,
        min_waiters: usize,
        timeout: std::time::Duration,
    ) -> bool {
        let mut st = self.inner.state.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        while st.2 < min_waiters {
            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return false;
            };
            let (next, _) = self.inner.waiter_cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
        true
    }

    /// Acquire `bytes` of memory budget, or return `None` immediately if the budget was cancelled.
    /// Allows a single reservation exceeding `max_bytes` when no other task holds budget so work can
    /// make forward progress; callers needing a hard cap must check `bytes <= max_bytes` separately.
    pub fn acquire(&self, bytes: usize) -> Option<BudgetGuard> {
        self.acquire_with_held(bytes, 0)
    }

    /// Bounded, per-connection-abortable variant of [`ByteBudget::acquire`] for network workers.
    /// Waits until `bytes` fit within `max_bytes` (or no other task holds memory), polling `should_abort`
    /// between short condvar waits so a peer disconnect or per-frame deadline wakes and exits this waiter
    /// without cancelling the worker-wide [`ByteBudget`].
    pub fn acquire_until<F>(
        &self,
        bytes: usize,
        deadline: std::time::Instant,
        mut should_abort: F,
    ) -> BudgetAcquireOutcome
    where
        F: FnMut() -> bool,
    {
        const POLL_SLICE: std::time::Duration = std::time::Duration::from_millis(20);
        if should_abort() {
            return BudgetAcquireOutcome::Aborted;
        }
        let mut st = self.inner.state.lock().unwrap();
        loop {
            if st.1 {
                return BudgetAcquireOutcome::Cancelled;
            }
            if crate::protocol::io_now() >= deadline {
                return BudgetAcquireOutcome::TimedOut;
            }
            if st.0 == 0 || st.0.saturating_add(bytes) <= self.inner.max_bytes {
                st.0 = st.0.saturating_add(bytes);
                return BudgetAcquireOutcome::Acquired(BudgetGuard {
                    budget: self.clone(),
                    bytes,
                });
            }
            drop(st);
            if should_abort() {
                return BudgetAcquireOutcome::Aborted;
            }
            let Some(rem) = deadline.checked_duration_since(crate::protocol::io_now()) else {
                return BudgetAcquireOutcome::TimedOut;
            };
            if rem.is_zero() {
                return BudgetAcquireOutcome::TimedOut;
            }
            st = self.inner.state.lock().unwrap();
            if st.1 {
                return BudgetAcquireOutcome::Cancelled;
            }
            if crate::protocol::io_now() >= deadline {
                return BudgetAcquireOutcome::TimedOut;
            }
            if st.0 == 0 || st.0.saturating_add(bytes) <= self.inner.max_bytes {
                st.0 = st.0.saturating_add(bytes);
                return BudgetAcquireOutcome::Acquired(BudgetGuard {
                    budget: self.clone(),
                    bytes,
                });
            }
            st.2 += 1;
            #[cfg(test)]
            self.inner.waiter_cvar.notify_all();
            let (next, _) = self
                .inner
                .cvar
                .wait_timeout(st, rem.min(POLL_SLICE))
                .unwrap();
            st = next;
            st.2 = st.2.saturating_sub(1);
            drop(st);
            if should_abort() {
                return BudgetAcquireOutcome::Aborted;
            }
            st = self.inner.state.lock().unwrap();
        }
    }

    /// Expand an existing reservation held by a single producer (e.g. coordinator reader) without deadlocking on itself.
    /// Shares the single-active-reservation forward-progress exception with [`ByteBudget::acquire`].
    pub fn acquire_additional(&self, bytes: usize, held_bytes: usize) -> Option<BudgetGuard> {
        self.acquire_with_held(bytes, held_bytes)
    }

    /// Non-blocking hard-cap budget acquisition (`used + bytes <= max_bytes`).
    /// This is the operation that strictly enforces the configured `max_bytes` limit without the
    /// forward-progress exception.
    pub fn try_acquire(&self, bytes: usize) -> Option<BudgetGuard> {
        let mut st = self.inner.state.lock().unwrap();
        if st.1 || st.0.saturating_add(bytes) > self.inner.max_bytes {
            return None;
        }
        st.0 = st.0.saturating_add(bytes);
        Some(BudgetGuard {
            budget: self.clone(),
            bytes,
        })
    }

    /// Record `bytes` already produced without blocking (prevents head-of-line deadlock on ordered writers),
    /// even if `used + bytes` temporarily exceeds `max_bytes` while other guards remain held, so
    /// subsequent [`ByteBudget::acquire`] calls wait until buffered outputs drain below `max_bytes`.
    pub fn reserve_unblocking(&self, bytes: usize) -> BudgetGuard {
        let mut st = self.inner.state.lock().unwrap();
        st.0 = st.0.saturating_add(bytes);
        BudgetGuard {
            budget: self.clone(),
            bytes,
        }
    }

    /// Signal permanent job termination so any blocked reader waiting in `acquire()` exits immediately.
    pub fn cancel(&self) {
        let mut st = self.inner.state.lock().unwrap();
        st.1 = true;
        self.inner.cvar.notify_all();
    }

    #[allow(dead_code)]
    pub fn used_bytes(&self) -> usize {
        self.inner.state.lock().unwrap().0
    }

    #[allow(dead_code)]
    pub fn max_bytes(&self) -> usize {
        self.inner.max_bytes
    }
}

pub struct BudgetGuard {
    budget: ByteBudget,
    bytes: usize,
}

impl BudgetGuard {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn merge(&mut self, mut other: BudgetGuard) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        other.bytes = 0;
    }

    pub fn shrink_to(&mut self, new_bytes: usize) {
        if new_bytes < self.bytes {
            let diff = self.bytes - new_bytes;
            self.bytes = new_bytes;
            let mut st = self.budget.inner.state.lock().unwrap();
            st.0 = st.0.saturating_sub(diff);
            self.budget.inner.cvar.notify_all();
        }
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut st = self.budget.inner.state.lock().unwrap();
        st.0 = st.0.saturating_sub(self.bytes);
        self.budget.inner.cvar.notify_all();
    }
}

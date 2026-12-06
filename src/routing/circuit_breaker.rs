use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::domain::Provider;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub cooldown: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakerSnapshot {
    pub provider: Provider,
    pub state: BreakerState,
    pub consecutive_failures: u32,
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct ProviderSlot {
    state: BreakerState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

impl Default for ProviderSlot {
    fn default() -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            opened_at: None,
        }
    }
}

// TODO: push breaker state to redis before running multiple instances
#[derive(Debug)]
pub struct CircuitBreaker {
    config: BreakerConfig,
    slots: Mutex<HashMap<Provider, ProviderSlot>>,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(BreakerConfig::default())
    }
}

impl CircuitBreaker {
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow_request(&self, provider: Provider) -> bool {
        self.allow_request_at(provider, Instant::now())
    }

    pub fn allow_request_at(&self, provider: Provider, now: Instant) -> bool {
        let mut slots = self.lock_slots();
        let Some(slot) = slots.get_mut(&provider) else {
            return true;
        };

        match slot.state {
            // concurrent half-open probes aren't serialized; acceptable for a single node
            BreakerState::Closed | BreakerState::HalfOpen => true,
            BreakerState::Open => match slot.opened_at {
                Some(opened_at) if now.saturating_duration_since(opened_at) < self.config.cooldown => false,
                _ => {
                    slot.state = BreakerState::HalfOpen;
                    true
                }
            },
        }
    }

    pub fn record_success(&self, provider: Provider) {
        let mut slots = self.lock_slots();
        slots.remove(&provider);
    }

    pub fn record_failure(&self, provider: Provider) {
        self.record_failure_at(provider, Instant::now());
    }

    pub fn record_failure_at(&self, provider: Provider, now: Instant) {
        let mut slots = self.lock_slots();
        let slot = slots.entry(provider).or_default();
        slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);

        let threshold = self.config.failure_threshold.max(1);
        if slot.state == BreakerState::HalfOpen || slot.consecutive_failures >= threshold {
            slot.state = BreakerState::Open;
            slot.opened_at = Some(now);
        }
    }

    pub fn snapshot(&self, provider: Provider) -> BreakerSnapshot {
        self.snapshot_at(provider, Instant::now())
    }

    pub fn snapshot_at(&self, provider: Provider, now: Instant) -> BreakerSnapshot {
        let slots = self.lock_slots();
        self.build_snapshot(provider, slots.get(&provider), now)
    }

    pub fn all_snapshots(&self) -> Vec<BreakerSnapshot> {
        let slots = self.lock_slots();
        let now = Instant::now();
        Provider::ALL
            .iter()
            .map(|&provider| self.build_snapshot(provider, slots.get(&provider), now))
            .collect()
    }

    pub fn reset(&self, provider: Provider) {
        let mut slots = self.lock_slots();
        slots.remove(&provider);
    }

    fn lock_slots(&self) -> MutexGuard<'_, HashMap<Provider, ProviderSlot>> {
        self.slots.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn build_snapshot(&self, provider: Provider, slot: Option<&ProviderSlot>, now: Instant) -> BreakerSnapshot {
        let Some(slot) = slot else {
            return BreakerSnapshot {
                provider,
                state: BreakerState::Closed,
                consecutive_failures: 0,
                retry_after_secs: None,
            };
        };

        let (state, retry_after_secs) = match slot.state {
            BreakerState::Closed => (BreakerState::Closed, None),
            BreakerState::HalfOpen => (BreakerState::HalfOpen, None),
            BreakerState::Open => match slot.opened_at {
                Some(opened_at) => {
                    let elapsed = now.saturating_duration_since(opened_at);
                    if elapsed >= self.config.cooldown {
                        (BreakerState::HalfOpen, None)
                    } else {
                        let remaining = self.config.cooldown.saturating_sub(elapsed);
                        (BreakerState::Open, Some(ceil_secs(remaining)))
                    }
                }
                None => (BreakerState::Open, None),
            },
        };

        BreakerSnapshot {
            provider,
            state,
            consecutive_failures: slot.consecutive_failures,
            retry_after_secs,
        }
    }
}

// avoid advertising Retry-After: 0 while the breaker is still blocking traffic
fn ceil_secs(d: Duration) -> u64 {
    d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0))
}

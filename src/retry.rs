use crate::{Error, HardwareMode, HardwareOptions, Id, Result};
use serde::{Deserialize, Serialize};

/// Durable compare-and-swap store for online retry state. Initialize only during
/// enrollment or authenticated kit recovery. Missing/damaged state must not reset
/// attempts. The vault's exclusive lease serializes access. This is not a TPM
/// monotonic counter and does not resist a privileged attacker restoring old files.
pub trait RetryJournal {
    fn read_retry(&mut self, epoch: Id) -> Result<Option<Vec<u8>>>;
    fn cas_retry(&mut self, epoch: Id, expected: Option<&[u8]>, next: &[u8]) -> Result<()>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlockAvailability {
    pub password_enabled: bool,
    pub presence_enabled: bool,
    pub fallback_required: bool,
    pub password_retry_after_seconds: u64,
    pub presence_retry_after_seconds: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempts {
    failures: u32,
    until: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryState {
    version: u32,
    epoch: Id,
    observed: u64,
    password: Attempts,
    presence: Attempts,
}
impl RetryState {
    fn empty(epoch: Id, now: u64) -> Self {
        Self {
            version: 1,
            epoch,
            observed: now,
            password: Attempts::default(),
            presence: Attempts::default(),
        }
    }
    fn decode(bytes: &[u8], epoch: Id) -> Result<Self> {
        if bytes.len() > 1024 {
            return Err(Error::InvalidFormat);
        }
        let state: Self = serde_json::from_slice(bytes)?;
        if state.version != 1 {
            return Err(Error::UnsupportedVersion);
        }
        if state.epoch != epoch {
            return Err(Error::Identity);
        }
        Ok(state)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    fn availability(&self, options: HardwareOptions, now: u64) -> UnlockAvailability {
        let fallback = options.mode == HardwareMode::PresenceWithPassword
            && self.presence.failures >= options.retries.presence_failures_before_fallback;
        UnlockAvailability {
            password_enabled: options.mode.password(),
            presence_enabled: options.mode.presence(),
            fallback_required: fallback,
            password_retry_after_seconds: self.password.until.saturating_sub(now),
            presence_retry_after_seconds: self.presence.until.saturating_sub(now),
        }
    }
}
fn commit(
    store: &mut impl RetryJournal,
    epoch: Id,
    old: Option<&[u8]>,
    next: &RetryState,
) -> Result<Vec<u8>> {
    let bytes = next.encode()?;
    store.cas_retry(epoch, old, &bytes)?;
    if store.read_retry(epoch)?.as_deref() != Some(&bytes) {
        return Err(Error::Conflict);
    }
    Ok(bytes)
}
pub(crate) fn initialize(store: &mut impl RetryJournal, epoch: Id) -> Result<()> {
    commit(store, epoch, None, &RetryState::empty(epoch, 0)).map(|_| ())
}
/// Only after verifying a recovery kit against the vault and its journal.
pub(crate) fn reset_after_recovery(store: &mut impl RetryJournal, epoch: Id) -> Result<()> {
    let old = store.read_retry(epoch)?;
    if let Some(bytes) = &old {
        RetryState::decode(bytes, epoch)?;
    }
    commit(store, epoch, old.as_deref(), &RetryState::empty(epoch, 0)).map(|_| ())
}
fn read(
    store: &mut impl RetryJournal,
    epoch: Id,
    options: HardwareOptions,
    now: u64,
) -> Result<(RetryState, Vec<u8>)> {
    if now > 253_402_297_199 {
        return Err(Error::InvalidFormat);
    }
    let mut bytes = store
        .read_retry(epoch)?
        .ok_or(Error::RetryStateUnavailable)?;
    let mut state = RetryState::decode(&bytes, epoch)?;
    // Rebase a backward clock jump once, keeping a bounded wait rather than a
    // deadline years into the future. Clock manipulation is outside this throttle.
    if now < state.observed {
        let maximum = u64::from(options.retries.maximum_delay_seconds);
        for attempts in [&mut state.password, &mut state.presence] {
            let remaining = attempts.until.saturating_sub(state.observed).min(maximum);
            attempts.until = now.saturating_add(remaining);
        }
        state.observed = now;
        bytes = commit(store, epoch, Some(&bytes), &state)?;
    }
    Ok((state, bytes))
}
pub(crate) fn availability(
    store: &mut impl RetryJournal,
    epoch: Id,
    options: HardwareOptions,
    now: u64,
) -> Result<UnlockAvailability> {
    let (state, _) = read(store, epoch, options, now)?;
    Ok(state.availability(options, now))
}
pub(crate) fn attempt<T>(
    store: &mut impl RetryJournal,
    epoch: Id,
    options: HardwareOptions,
    presence: bool,
    now: u64,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let (before, bytes) = read(store, epoch, options, now)?;
    let view = before.availability(options, now);
    if presence && view.fallback_required {
        return Err(Error::FallbackRequired);
    }
    if (presence && !view.presence_enabled) || (!presence && !view.password_enabled) {
        return Err(Error::Unavailable);
    }
    let wait = if presence {
        view.presence_retry_after_seconds
    } else {
        view.password_retry_after_seconds
    };
    if wait != 0 {
        return Err(Error::RateLimited {
            retry_after_seconds: wait,
        });
    }
    let mut reserved = before.clone();
    reserved.observed = now;
    let route = if presence {
        &mut reserved.presence
    } else {
        &mut reserved.password
    };
    route.failures = route.failures.saturating_add(1);
    route.until = now.saturating_add(options.retries.delay(route.failures));
    // Reserve before checking a credential: process death cannot buy a free guess.
    let reserved_bytes = commit(store, epoch, Some(&bytes), &reserved)?;
    match operation() {
        Ok(value) => {
            commit(
                store,
                epoch,
                Some(&reserved_bytes),
                &RetryState::empty(epoch, now),
            )?;
            Ok(value)
        }
        Err(Error::Authentication) => Err(Error::Authentication),
        Err(Error::HardwareLockout) => {
            if presence && options.mode == HardwareMode::PresenceWithPassword {
                reserved.presence.failures = options.retries.presence_failures_before_fallback;
                commit(store, epoch, Some(&reserved_bytes), &reserved)?;
            }
            Err(Error::HardwareLockout)
        }
        Err(error) => {
            // Cancellation, missing hardware and I/O failures aren't wrong credentials.
            commit(store, epoch, Some(&reserved_bytes), &before)?;
            Err(error)
        }
    }
}

#[cfg(feature = "sqlite")]
impl RetryJournal for crate::SqliteJournal {
    fn read_retry(&mut self, epoch: Id) -> Result<Option<Vec<u8>>> {
        use rusqlite::OptionalExtension;
        self.ensure_retry_table()?;
        self.connection
            .query_row(
                "SELECT state FROM vault_retries WHERE epoch=?1 AND length(state)<=1024",
                [epoch.0.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Adapter("retry journal read failed".into()))
    }
    fn cas_retry(&mut self, epoch: Id, expected: Option<&[u8]>, next: &[u8]) -> Result<()> {
        use rusqlite::OptionalExtension;
        RetryState::decode(next, epoch)?;
        self.ensure_retry_table()?;
        let tx = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| Error::Adapter("retry transaction failed".into()))?;
        let current: Option<Vec<u8>> = tx
            .query_row(
                "SELECT state FROM vault_retries WHERE epoch=?1",
                [epoch.0.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Adapter("retry read failed".into()))?;
        if current.as_deref() != expected {
            return Err(Error::Conflict);
        }
        tx.execute("INSERT INTO vault_retries(epoch,state) VALUES(?1,?2) ON CONFLICT(epoch) DO UPDATE SET state=excluded.state", rusqlite::params![epoch.0.as_slice(), next])
            .map_err(|_| Error::Adapter("retry write failed".into()))?;
        tx.commit()
            .map_err(|_| Error::Adapter("retry commit uncertain".into()))
    }
}
#[cfg(feature = "sqlite")]
impl crate::SqliteJournal {
    fn ensure_retry_table(&self) -> Result<()> {
        self.connection.execute_batch("CREATE TABLE IF NOT EXISTS vault_retries(epoch BLOB PRIMARY KEY NOT NULL CHECK(length(epoch)=16),state BLOB NOT NULL CHECK(length(state)<=1024))")
            .map_err(|_| Error::Adapter("retry schema unavailable".into()))
    }
}

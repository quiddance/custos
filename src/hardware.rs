//! Device-bound credential contracts. OS prompts and key custody must be one operation.
use crate::{Error, Id, Result, SecretKey};
use serde::{Deserialize, Serialize};

/// The adapter must enforce this policy on the hardware operation itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum HardwareProtection {
    Device = 1,
    Biometric = 2,
    /// OS-owned authentication, which may offer an OS PIN/password as well as biometry.
    UserPresence = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum HardwareMode {
    PresenceWithPassword = 1,
    PresenceOnly = 2,
    PasswordOnly = 3,
}
impl HardwareMode {
    pub(crate) fn password(self) -> bool {
        self != Self::PresenceOnly
    }
    pub(crate) fn presence(self) -> bool {
        self != Self::PasswordOnly
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwareCapabilities {
    pub device: bool,
    pub biometric: bool,
    pub user_presence: bool,
}
impl HardwareCapabilities {
    pub fn supports(self, policy: HardwareProtection) -> bool {
        match policy {
            HardwareProtection::Device => self.device,
            HardwareProtection::Biometric => self.biometric,
            HardwareProtection::UserPresence => self.user_presence,
        }
    }
}

/// A hardware-sealed random key, not a software key preceded by a biometric Boolean.
/// Refuse unsupported hardware and policies. Never overwrite an ID or delete keys
/// after an uncertain commit. `load` must check the stored policy and hardware identity.
/// Returning the transient key is permitted; exporting its hardware protector is not.
pub trait HardwareKeyStore {
    fn capabilities(&mut self) -> Result<HardwareCapabilities>;
    fn store_new(&mut self, id: Id, protection: HardwareProtection, key: &SecretKey) -> Result<()>;
    fn load(&mut self, id: Id, protection: HardwareProtection) -> Result<SecretKey>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    pub presence_failures_before_fallback: u32,
    pub initial_delay_seconds: u32,
    pub maximum_delay_seconds: u32,
}
impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            presence_failures_before_fallback: 3,
            initial_delay_seconds: 1,
            maximum_delay_seconds: 300,
        }
    }
}
impl RetryPolicy {
    pub(crate) fn validate(self) -> Result<()> {
        if !(1..=10).contains(&self.presence_failures_before_fallback)
            || !(1..=60).contains(&self.initial_delay_seconds)
            || self.maximum_delay_seconds < self.initial_delay_seconds
            || self.maximum_delay_seconds > 3600
        {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
    pub(crate) fn delay(self, failures: u32) -> u64 {
        u64::from(self.initial_delay_seconds)
            .saturating_mul(1u64 << failures.saturating_sub(1).min(32))
            .min(u64::from(self.maximum_delay_seconds))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareOptions {
    pub mode: HardwareMode,
    pub presence: HardwareProtection,
    pub retries: RetryPolicy,
}
impl HardwareOptions {
    pub(crate) fn validate(self) -> Result<()> {
        self.retries.validate()?;
        if self.presence == HardwareProtection::Device {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
    pub(crate) fn check(self, store: &mut impl HardwareKeyStore) -> Result<()> {
        self.validate()?;
        let caps = store.capabilities()?;
        if (self.mode.password() && !caps.device)
            || (self.mode.presence() && !caps.supports(self.presence))
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

pub enum HardwareCredential<'a> {
    Password(&'a str),
    Presence,
}
impl HardwareCredential<'_> {
    pub(crate) fn presence(&self) -> bool {
        matches!(self, Self::Presence)
    }
}

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{decrypt, encrypt, random};
use crate::{
    Error, HardwareCredential, HardwareKeyStore, HardwareOptions, HardwareProtection, Id, Result,
    RetryJournal, SecretKey,
};
use hkdf::Hkdf;

pub const MAX_ENVELOPE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kdf {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}
impl Default for Kdf {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}
impl Kdf {
    fn validate(self) -> Result<()> {
        if !(8192..=262_144).contains(&self.memory_kib)
            || !(1..=10).contains(&self.iterations)
            || !(1..=4).contains(&self.parallelism)
        {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
    fn derive(self, password: &str, salt: &[u8; 16]) -> Result<SecretKey> {
        self.validate()?;
        if password.is_empty() || password.len() > 1024 {
            return Err(Error::Authentication);
        }
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::Derivation)?;
        let mut key = Zeroizing::new([0; 32]);
        let mut blocks = Zeroizing::new(Vec::new());
        blocks
            .try_reserve_exact(params.block_count())
            .map_err(|_| Error::Derivation)?;
        blocks.resize(params.block_count(), Block::default());
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password.as_bytes(), salt, key.as_mut(), &mut *blocks)
            .map_err(|_| Error::Derivation)?;
        Ok(SecretKey(key))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticationPolicy {
    Password,
    PasswordOrDevice,
    Device,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedKey {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceSlot {
    id: Id,
    wrapped: WrappedKey,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HardwareEnvelope {
    pub(crate) options: HardwareOptions,
    pub(crate) epoch: Id,
    password: Option<DeviceSlot>,
    presence: Option<DeviceSlot>,
}

/// Versioned, authenticated metadata. Contains ciphertext, never a plaintext key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    version: u16,
    vault: Id,
    generation: u64,
    kdf: Kdf,
    salt: [u8; 16],
    password: Option<WrappedKey>,
    device: Option<DeviceSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hardware: Option<HardwareEnvelope>,
    mac: [u8; 32],
}

impl Envelope {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::InvalidFormat);
        }
        let version: serde_json::Value = serde_json::from_slice(bytes)?;
        if !(1..=3).contains(
            &version
                .get("version")
                .and_then(serde_json::Value::as_u64)
                .ok_or(Error::InvalidFormat)?,
        ) {
            return Err(Error::UnsupportedVersion);
        }
        let result: Self = serde_json::from_slice(bytes)?;
        if !(1..=3).contains(&result.version) {
            return Err(Error::UnsupportedVersion);
        }
        result.kdf.validate()?;
        if result.generation == 0
            || result
                .password
                .as_ref()
                .is_some_and(|p| p.ciphertext.len() != 48)
            || (result.version < 3
                && result.password.is_none()
                && (result.version == 1 || result.device.is_none()))
            || result
                .device
                .as_ref()
                .is_some_and(|s| s.wrapped.ciphertext.len() != 48)
        {
            return Err(Error::InvalidFormat);
        }
        if result.version == 3 {
            let hardware = result.hardware.as_ref().ok_or(Error::InvalidFormat)?;
            hardware.options.validate()?;
            if result.password.is_some()
                || result.device.is_some()
                || hardware.options.mode.password() != hardware.password.is_some()
                || hardware.options.mode.presence() != hardware.presence.is_some()
                || [&hardware.password, &hardware.presence]
                    .into_iter()
                    .flatten()
                    .any(|s| s.wrapped.ciphertext.len() != 48)
            {
                return Err(Error::InvalidFormat);
            }
        } else if result.hardware.is_some() {
            return Err(Error::InvalidFormat);
        }
        Ok(result)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    pub fn vault_id(&self) -> Id {
        self.vault
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn kdf(&self) -> Kdf {
        self.kdf
    }
    pub fn device_id(&self) -> Option<Id> {
        self.device.as_ref().map(|s| s.id)
    }
    pub(crate) fn is_portable_password(&self) -> bool {
        self.version == 1
            && self.password.is_some()
            && self.device.is_none()
            && self.hardware.is_none()
    }
    pub fn authentication_policy(&self) -> AuthenticationPolicy {
        if let Some(hardware) = &self.hardware {
            return match hardware.options.mode {
                crate::HardwareMode::PresenceWithPassword => AuthenticationPolicy::PasswordOrDevice,
                crate::HardwareMode::PresenceOnly => AuthenticationPolicy::Device,
                crate::HardwareMode::PasswordOnly => AuthenticationPolicy::Password,
            };
        }
        match (self.password.is_some(), self.device.is_some()) {
            (true, true) => AuthenticationPolicy::PasswordOrDevice,
            (false, true) => AuthenticationPolicy::Device,
            _ => AuthenticationPolicy::Password,
        }
    }
    pub(crate) fn new(
        vault: Id,
        generation: u64,
        password: &str,
        root: &SecretKey,
        kdf: Kdf,
    ) -> Result<Self> {
        validate_new_password(password)?;
        if generation == 0 {
            return Err(Error::InvalidFormat);
        }
        let salt = random()?;
        let kek = kdf.derive(password, &salt)?;
        let wrapped = wrap(&kek, root, &password_aad(vault))?;
        let mut result = Self {
            version: 1,
            vault,
            generation,
            kdf,
            salt,
            password: Some(wrapped),
            device: None,
            hardware: None,
            mac: [0; 32],
        };
        result.sign(root)?;
        Ok(result)
    }
    pub(crate) fn new_application(vault: Id, password: &str, root: &SecretKey) -> Result<Self> {
        validate_application_secret(password)?;
        let salt = random()?;
        let wrapped = wrap(
            &Kdf::default().derive(password, &salt)?,
            root,
            &password_aad(vault),
        )?;
        let mut result = Self {
            version: 2,
            vault,
            generation: 1,
            kdf: Kdf::default(),
            salt,
            password: Some(wrapped),
            device: None,
            hardware: None,
            mac: [0; 32],
        };
        result.sign(root)?;
        Ok(result)
    }
    pub(crate) fn application_generation(
        mut self,
        generation: u64,
        root: &SecretKey,
    ) -> Result<Self> {
        if generation == 0 {
            return Err(Error::InvalidFormat);
        }
        self.generation = generation;
        self.sign(root)?;
        Ok(self)
    }
    pub(crate) fn new_device(vault: Id, root: &SecretKey, id: Id, key: &SecretKey) -> Result<Self> {
        let mut result = Self {
            version: 2,
            vault,
            generation: 1,
            kdf: Kdf::default(),
            salt: random()?,
            password: None,
            device: Some(DeviceSlot {
                id,
                wrapped: wrap(key, root, &device_aad(vault, id))?,
            }),
            hardware: None,
            mac: [0; 32],
        };
        result.sign(root)?;
        Ok(result)
    }
    pub(crate) fn open_password(&self, password: &str) -> Result<SecretKey> {
        let wrapped = self.password.as_ref().ok_or(Error::Unavailable)?;
        let kek = self.kdf.derive(password, &self.salt)?;
        let root = unwrap(&kek, wrapped, &password_aad(self.vault))?;
        self.verify(&root)?;
        Ok(root)
    }
    pub(crate) fn open_device(&self, key: &SecretKey) -> Result<SecretKey> {
        let slot = self.device.as_ref().ok_or(Error::Unavailable)?;
        let root = unwrap(key, &slot.wrapped, &device_aad(self.vault, slot.id))?;
        self.verify(&root)?;
        Ok(root)
    }
    pub(crate) fn replace_application_route(
        &self,
        root: &SecretKey,
        password: Option<&str>,
        device: Option<(Id, &SecretKey)>,
    ) -> Result<Self> {
        if self.hardware.is_some() {
            return Err(Error::Unavailable);
        }
        self.verify(root)?;
        let mut result = match (password, device) {
            (Some(password), None) => Self::new_application(self.vault, password, root)?,
            (None, Some((id, key))) => Self::new_device(self.vault, root, id, key)?,
            _ => return Err(Error::InvalidFormat),
        };
        result.generation = self.next_generation()?;
        result.sign(root)?;
        let verified = match password {
            Some(password) => result.open_password(password)?,
            None => result.open_device(device.ok_or(Error::InvalidFormat)?.1)?,
        };
        if !verified.same(root) {
            return Err(Error::Authentication);
        }
        Ok(result)
    }
    pub(crate) fn change_password(&self, root: &SecretKey, password: &str) -> Result<Self> {
        if self.hardware.is_some() {
            return Err(Error::Unavailable);
        }
        self.verify(root)?;
        let mut result = Self::new(
            self.vault,
            self.next_generation()?,
            password,
            root,
            Kdf::default(),
        )?;
        result.device = self.device.clone();
        result.sign(root)?;
        // A typo in serialization/KDF must not replace the last password route.
        if !result.open_password(password)?.same(root) {
            return Err(Error::Authentication);
        }
        Ok(result)
    }
    pub(crate) fn add_device(&self, root: &SecretKey, id: Id, key: &SecretKey) -> Result<Self> {
        if self.hardware.is_some() {
            return Err(Error::Unavailable);
        }
        self.verify(root)?;
        let mut result = self.clone();
        result.generation = self.next_generation()?;
        result.device = Some(DeviceSlot {
            id,
            wrapped: wrap(key, root, &device_aad(self.vault, id))?,
        });
        result.sign(root)?;
        if !result.open_device(key)?.same(root) {
            return Err(Error::Authentication);
        }
        Ok(result)
    }
    pub(crate) fn remove_device(&self, root: &SecretKey) -> Result<Self> {
        if self.hardware.is_some() {
            return Err(Error::Unavailable);
        }
        self.verify(root)?;
        let mut result = self.clone();
        result.generation = self.next_generation()?;
        if result.password.is_none() {
            return Err(Error::State);
        }
        result.device = None;
        result.sign(root)?;
        Ok(result)
    }
    pub fn hardware_options(&self) -> Option<HardwareOptions> {
        self.hardware.as_ref().map(|h| h.options)
    }
    pub(crate) fn hardware(&self) -> Result<&HardwareEnvelope> {
        self.hardware.as_ref().ok_or(Error::Unavailable)
    }
    pub(crate) fn new_hardware(
        vault: Id,
        generation: u64,
        root: &SecretKey,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<Self> {
        options.validate()?;
        if options.mode.password() != password.is_some() || generation == 0 {
            return Err(Error::InvalidFormat);
        }
        if let Some(password) = password {
            validate_application_secret(password)?;
        }
        options.check(store)?;
        let salt = random()?;
        let kdf = Kdf::default();
        let mut make_slot = |protection, password: Option<&str>| -> Result<DeviceSlot> {
            let id = Id::random()?;
            let key = SecretKey::generate()?;
            store.store_new(id, protection, &key)?;
            if !store.load(id, protection)?.same(&key) {
                return Err(Error::Authentication);
            }
            let kek = hardware_kek(
                &key,
                password.map(|p| kdf.derive(p, &salt)).transpose()?.as_ref(),
                vault,
                id,
            )?;
            let wrapped = wrap(&kek, root, &hardware_aad(vault, id, protection))?;
            if !unwrap(&kek, &wrapped, &hardware_aad(vault, id, protection))?.same(root) {
                return Err(Error::Authentication);
            }
            Ok(DeviceSlot { id, wrapped })
        };
        let password = password
            .map(|p| make_slot(HardwareProtection::Device, Some(p)))
            .transpose()?;
        let presence = if options.mode.presence() {
            Some(make_slot(options.presence, None)?)
        } else {
            None
        };
        let epoch = Id::random()?;
        crate::retry::initialize(retries, epoch)?;
        let mut result = Self {
            version: 3,
            vault,
            generation,
            kdf,
            salt,
            password: None,
            device: None,
            hardware: Some(HardwareEnvelope {
                options,
                epoch,
                password,
                presence,
            }),
            mac: [0; 32],
        };
        result.sign(root)?;
        Ok(result)
    }
    pub(crate) fn open_hardware(
        &self,
        credential: &HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
    ) -> Result<SecretKey> {
        let hardware = self.hardware()?;
        let (slot, protection, password) = match credential {
            HardwareCredential::Password(password) => (
                hardware.password.as_ref(),
                HardwareProtection::Device,
                Some(*password),
            ),
            HardwareCredential::Presence => {
                (hardware.presence.as_ref(), hardware.options.presence, None)
            }
        };
        let slot = slot.ok_or(Error::Unavailable)?;
        if !store.capabilities()?.supports(protection) {
            return Err(Error::Unavailable);
        }
        let password_key = password
            .map(|p| self.kdf.derive(p, &self.salt))
            .transpose()?;
        let key = store.load(slot.id, protection)?;
        let kek = hardware_kek(&key, password_key.as_ref(), self.vault, slot.id)?;
        let root = unwrap(
            &kek,
            &slot.wrapped,
            &hardware_aad(self.vault, slot.id, protection),
        )?;
        self.verify(&root)?;
        Ok(root)
    }
    fn next_generation(&self) -> Result<u64> {
        self.generation.checked_add(1).ok_or(Error::Exhausted)
    }
    fn body(&self) -> Result<Vec<u8>> {
        if let Some(hardware) = &self.hardware {
            return Ok(serde_json::to_vec(&(
                self.version,
                self.vault,
                self.generation,
                self.kdf,
                self.salt,
                hardware,
            ))?);
        }
        Ok(serde_json::to_vec(&(
            self.version,
            self.vault,
            self.generation,
            self.kdf,
            self.salt,
            &self.password,
            &self.device,
        ))?)
    }
    fn authenticator(&self, root: &SecretKey) -> Result<Hmac<Sha256>> {
        let key = root.derive(self.vault, b"aven-crypto/envelope-mac/v1")?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.expose()).map_err(|_| Error::Derivation)?;
        mac.update(&self.body()?);
        Ok(mac)
    }
    fn sign(&mut self, root: &SecretKey) -> Result<()> {
        self.mac = self.authenticator(root)?.finalize().into_bytes().into();
        Ok(())
    }
    pub(crate) fn verify(&self, root: &SecretKey) -> Result<()> {
        self.authenticator(root)?
            .verify_slice(&self.mac)
            .map_err(|_| Error::Authentication)
    }
}

pub fn validate_application_secret(password: &str) -> Result<()> {
    let numeric = password.bytes().all(|b| b.is_ascii_digit());
    if password.len() > 1024
        || password.trim().is_empty()
        || if numeric {
            !(6..=12).contains(&password.len())
        } else {
            password.chars().count() < 8
        }
    {
        return Err(Error::PasswordPolicy);
    }
    Ok(())
}
pub(crate) fn validate_new_password(password: &str) -> Result<()> {
    if password.len() > 1024
        || password.chars().count() < 12
        || password.trim().is_empty()
        || password.chars().all(|c| c.is_numeric())
    {
        return Err(Error::PasswordPolicy);
    }
    Ok(())
}
fn hardware_kek(
    device: &SecretKey,
    password: Option<&SecretKey>,
    vault: Id,
    slot: Id,
) -> Result<SecretKey> {
    let mut key = Zeroizing::new([0; 32]);
    let domain = if password.is_some() {
        b"aven-crypto/hardware-password/v3".as_slice()
    } else {
        b"aven-crypto/hardware-presence/v3".as_slice()
    };
    Hkdf::<Sha256>::new(password.map(|p| p.expose().as_slice()), device.expose())
        .expand(&[domain, &vault.0, &slot.0].concat(), key.as_mut())
        .map_err(|_| Error::Derivation)?;
    Ok(SecretKey(key))
}
fn hardware_aad(vault: Id, slot: Id, protection: HardwareProtection) -> Vec<u8> {
    [
        b"aven-crypto/hardware-wrap/v3".as_slice(),
        &vault.0,
        &slot.0,
        &(protection as u32).to_le_bytes(),
    ]
    .concat()
}
fn password_aad(vault: Id) -> Vec<u8> {
    [b"aven-crypto/password/v1".as_slice(), &vault.0].concat()
}
fn device_aad(vault: Id, slot: Id) -> Vec<u8> {
    [b"aven-crypto/device/v1".as_slice(), &vault.0, &slot.0].concat()
}
fn wrap(kek: &SecretKey, root: &SecretKey, aad: &[u8]) -> Result<WrappedKey> {
    let nonce = random()?;
    Ok(WrappedKey {
        nonce,
        ciphertext: encrypt(kek, &nonce, aad, root.expose())?,
    })
}
fn unwrap(kek: &SecretKey, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretKey> {
    SecretKey::from_bytes(&decrypt(kek, &wrapped.nonce, aad, &wrapped.ciphertext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Envelope, SecretKey) {
        let root = SecretKey::from_bytes(&[0x41; 32]).unwrap();
        let vault = Id([0x12; 16]);
        let kdf = Kdf {
            memory_kib: 8192,
            iterations: 1,
            parallelism: 1,
        };
        let salt = [0x23; 16];
        let kek = kdf.derive("fixture password only", &salt).unwrap();
        let nonce = [0x34; 24];
        let mut envelope = Envelope {
            version: 1,
            vault,
            generation: 1,
            kdf,
            salt,
            password: Some(WrappedKey {
                nonce,
                ciphertext: encrypt(&kek, &nonce, &password_aad(vault), root.expose()).unwrap(),
            }),
            device: None,
            hardware: None,
            mac: [0; 32],
        };
        envelope.sign(&root).unwrap();
        (envelope, root)
    }
    #[test]
    fn every_envelope_component_is_authenticated() {
        let (envelope, root) = fixture();
        assert!(envelope
            .open_password("fixture password only")
            .unwrap()
            .same(&root));
        for field in ["vault", "generation", "salt", "kdf", "password", "mac"] {
            let mut value = serde_json::to_value(&envelope).unwrap();
            match field {
                "generation" => value[field] = 2.into(),
                "kdf" => value[field]["iterations"] = 2.into(),
                "password" => {
                    value[field]["ciphertext"][0] =
                        ((value[field]["ciphertext"][0].as_u64().unwrap() + 1) % 256).into()
                }
                _ => value[field][0] = ((value[field][0].as_u64().unwrap() + 1) % 256).into(),
            }
            let altered = Envelope::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
            assert!(
                altered.open_password("fixture password only").is_err(),
                "{field}"
            );
        }
        let mut value = serde_json::to_value(&envelope).unwrap();
        value["kdf"]["memory_kib"] = u32::MAX.into();
        assert!(Envelope::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        value["version"] = 50.into();
        value["kdf"] = "a future KDF".into();
        assert!(matches!(
            Envelope::decode(&serde_json::to_vec(&value).unwrap()),
            Err(Error::UnsupportedVersion)
        ));
    }
    #[test]
    fn v2_authentication_routes_and_version_are_authenticated() {
        let root = SecretKey::from_bytes(&[0x41; 32]).unwrap();
        let vault = Id([0x12; 16]);
        let key = SecretKey::from_bytes(&[0x51; 32]).unwrap();
        let envelope = Envelope::new_device(vault, &root, Id([0x22; 16]), &key).unwrap();
        assert_eq!(
            envelope.authentication_policy(),
            AuthenticationPolicy::Device
        );
        assert!(envelope.open_password("123456").is_err());
        assert!(envelope.open_device(&key).unwrap().same(&root));
        for field in ["version", "device", "password", "generation"] {
            let mut value = serde_json::to_value(&envelope).unwrap();
            match field {
                "version" => value[field] = 1.into(),
                "device" => value[field]["id"][0] = 3.into(),
                "password" => value[field] = value["device"]["wrapped"].clone(),
                _ => value[field] = 2.into(),
            }
            if let Ok(changed) = Envelope::decode(&serde_json::to_vec(&value).unwrap()) {
                assert!(changed.open_device(&key).is_err(), "{field}");
                assert!(changed.open_password("123456").is_err(), "{field}");
            }
        }
        let application = Envelope::new_application(vault, "123456", &root).unwrap();
        assert!(!application.is_portable_password());
        assert!(application.open_device(&key).is_err());
        assert!(application.open_password("123456").unwrap().same(&root));
        let mut no_routes = serde_json::to_value(application).unwrap();
        no_routes["password"] = serde_json::Value::Null;
        assert!(Envelope::decode(&serde_json::to_vec(&no_routes).unwrap()).is_err());
    }
    #[test]
    fn format_v1_known_answer() {
        use sha2::Digest;
        let (envelope, _) = fixture();
        let hash = format!("{:x}", Sha256::digest(envelope.encode().unwrap()));
        assert_eq!(
            hash,
            "7c08c4e74d03d7156b5f31c04a3cf29933cd4b95332e1dbf4371449ed6d86064"
        );
    }
    #[test]
    fn kdf_bounds_and_unicode_password_policy() {
        for kdf in [
            Kdf {
                memory_kib: 8191,
                ..Kdf::default()
            },
            Kdf {
                iterations: 11,
                ..Kdf::default()
            },
            Kdf {
                parallelism: 0,
                ..Kdf::default()
            },
        ] {
            assert!(kdf.derive("fixture password only", &[0; 16]).is_err());
        }
        for password in ["            ", "😀😀😀", "１２３４５６７８９０１２"] {
            assert!(validate_new_password(password).is_err());
        }
        assert!(validate_new_password("long phrase 🔐 for testing").is_ok());
    }
}

use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);

impl Id {
    pub fn random() -> Result<Self> {
        Ok(Self(random()?))
    }
}

/// Deliberately has no Debug, Clone, Serialize, or implicit byte conversion.
pub struct SecretKey(pub(crate) Zeroizing<[u8; 32]>);

impl SecretKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random()?)))
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        if bytes.len() != key.len() {
            return Err(Error::InvalidFormat);
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }
    /// Adapter boundary only. Never log, persist in plaintext, or put in argv/env.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    pub(crate) fn derive(&self, id: Id, purpose: &[u8]) -> Result<Self> {
        let mut output = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&id.0), self.expose())
            .expand(purpose, output.as_mut())
            .map_err(|_| Error::Derivation)?;
        Ok(Self(output))
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        bool::from(self.expose().ct_eq(other.expose()))
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

pub(crate) fn encrypt(
    key: &SecretKey,
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
    buffer.extend_from_slice(plaintext);
    XChaCha20Poly1305::new(key.expose().into())
        .encrypt_in_place(XNonce::from_slice(nonce), aad, &mut *buffer)
        .map_err(|_| Error::Authentication)?;
    Ok(buffer.to_vec())
}

pub(crate) fn decrypt(
    key: &SecretKey,
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt_in_place(XNonce::from_slice(nonce), aad, &mut *buffer)
        .map_err(|_| Error::Authentication)?;
    Ok(buffer)
}

/// Offline secret: possession grants full vault access. Store separately from the vault.
/// Its checksum detects accidental damage, not malicious substitution.
pub struct RecoveryKit {
    pub(crate) id: Id,
    pub(crate) root: SecretKey,
}

impl RecoveryKit {
    pub const SIZE: usize = 90;
    pub fn vault_id(&self) -> Id {
        self.id
    }
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::SIZE));
        bytes.extend_from_slice(b"AVENRCVR");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&self.id.0);
        bytes.extend_from_slice(self.root.expose());
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }
    pub fn import(bytes: &[u8], expected_vault: Id) -> Result<Self> {
        if bytes.len() != Self::SIZE || &bytes[..8] != b"AVENRCVR" {
            return Err(Error::InvalidFormat);
        }
        if bytes[8..10] != 1u16.to_le_bytes() {
            return Err(Error::UnsupportedVersion);
        }
        let checksum = Sha256::digest(&bytes[..58]);
        if !bool::from(checksum.as_slice().ct_eq(&bytes[58..])) {
            return Err(Error::Authentication);
        }
        if bytes[10..26] != expected_vault.0 {
            return Err(Error::Identity);
        }
        Ok(Self {
            id: expected_vault,
            root: SecretKey::from_bytes(&bytes[26..58])?,
        })
    }
    /// Rebuild lost key metadata without changing the backend unlock key.
    pub fn rebuild_envelope(&self, password: &str, generation: u64) -> Result<crate::Envelope> {
        crate::Envelope::new(
            self.id,
            generation,
            password,
            &self.root,
            crate::Kdf::default(),
        )
    }
    pub(crate) fn backend_key(&self) -> Result<SecretKey> {
        self.root.derive(self.id, b"aven-crypto/backend-key/v1")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_separation_aead_tamper_and_wrong_keys() {
        let root = SecretKey::from_bytes(&[1; 32]).unwrap();
        let key = root.derive(Id([2; 16]), b"purpose one").unwrap();
        assert!(!key.same(&root.derive(Id([2; 16]), b"purpose two").unwrap()));
        assert!(!key.same(&root.derive(Id([3; 16]), b"purpose one").unwrap()));
        let ciphertext = encrypt(&key, &[4; 24], b"identity", b"private fixture").unwrap();
        assert_eq!(
            &*decrypt(&key, &[4; 24], b"identity", &ciphertext).unwrap(),
            b"private fixture"
        );
        for n in 0..ciphertext.len() {
            let mut damaged = ciphertext.clone();
            damaged[n] ^= 1;
            assert!(decrypt(&key, &[4; 24], b"identity", &damaged).is_err());
        }
        assert!(decrypt(&key, &[5; 24], b"identity", &ciphertext).is_err());
        assert!(decrypt(&key, &[4; 24], b"other identity", &ciphertext).is_err());
        assert!(decrypt(&root, &[4; 24], b"identity", &ciphertext).is_err());
    }
    #[test]
    fn recovery_kit_and_backend_key_keep_v1_format() {
        // Frozen synthetic bytes from the pre-Custos format, independent of its writer.
        let encoded = [
            65, 86, 69, 78, 82, 67, 86, 82, 1, 0, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
            18, 18, 18, 18, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65,
            65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 144, 190, 98, 123, 153, 1, 231,
            3, 58, 230, 61, 185, 94, 28, 241, 2, 70, 129, 145, 49, 98, 111, 110, 113, 206, 189,
            125, 241, 106, 205, 76, 224,
        ];
        let kit = RecoveryKit::import(&encoded, Id([0x12; 16])).unwrap();
        assert_eq!(&*kit.export(), &encoded);
        assert_eq!(
            kit.backend_key().unwrap().expose(),
            &[
                101, 113, 14, 34, 153, 131, 129, 38, 72, 123, 102, 153, 33, 198, 185, 143, 114, 31,
                210, 138, 106, 148, 226, 111, 15, 97, 42, 183, 37, 50, 126, 234
            ]
        );
    }

    #[test]
    fn hkdf_rfc5869_case_one() {
        let ikm = [0x0b; 22];
        let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut output = [0; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm)
            .expand(&info, &mut output)
            .unwrap();
        let hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}

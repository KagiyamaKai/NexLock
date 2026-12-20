use std::fs;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::errors::{AppError, AppResult};

type HmacSha256 = Hmac<Sha256>;

const KEY_FILE_MAGIC: &[u8; 5] = b"NXLK1";

/// Key hierarchy root.
///
/// A random 32-byte data encryption key (DEK) and a random 32-byte token
/// pepper are generated on first run, wrapped together with Windows DPAPI
/// (current-user scope, UI forbidden) and stored in `%LOCALAPPDATA%\NEXLOCK\key.bin`.
/// The DEK encrypts TOTP secrets and SMTP passwords with AES-256-GCM. The
/// pepper keys HMAC-SHA256 for low-entropy codes (6-digit email codes).
#[derive(Clone)]
pub struct KeyVault {
    dek: [u8; 32],
    pepper: [u8; 32],
}

impl std::fmt::Debug for KeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyVault(<redacted>)")
    }
}

impl KeyVault {
    /// Build a vault from explicit key material (tests / internal use).
    pub fn from_keys(dek: [u8; 32], pepper: [u8; 32]) -> Self {
        KeyVault { dek, pepper }
    }

    /// Ephemeral random vault that is not persisted (tests, in-memory databases).
    pub fn random() -> Self {
        let mut dek = [0u8; 32];
        let mut pepper = [0u8; 32];
        OsRng.fill_bytes(&mut dek);
        OsRng.fill_bytes(&mut pepper);
        KeyVault { dek, pepper }
    }

    /// Load the vault from `path`, creating it atomically on first run.
    pub fn load_or_create(path: &Path) -> AppResult<Self> {
        if path.exists() {
            let raw = fs::read(path).map_err(|e| AppError::Io(e.to_string()))?;
            return Self::from_key_file(&raw);
        }
        let mut key_material = [0u8; 64];
        OsRng.fill_bytes(&mut key_material);
        let protected = dpapi_protect(&key_material)?;
        let mut file = Vec::with_capacity(KEY_FILE_MAGIC.len() + protected.len());
        file.extend_from_slice(KEY_FILE_MAGIC);
        file.extend_from_slice(&protected);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| AppError::Io(e.to_string()))?;
        }
        let tmp = path.with_extension("bin.tmp");
        fs::write(&tmp, &file).map_err(|e| AppError::Io(e.to_string()))?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path).map_err(|e| AppError::Io(e.to_string()))?;

        let mut dek = [0u8; 32];
        let mut pepper = [0u8; 32];
        dek.copy_from_slice(&key_material[..32]);
        pepper.copy_from_slice(&key_material[32..]);
        Ok(KeyVault { dek, pepper })
    }

    fn from_key_file(raw: &[u8]) -> AppResult<Self> {
        if raw.len() < KEY_FILE_MAGIC.len() + 8 || &raw[..KEY_FILE_MAGIC.len()] != KEY_FILE_MAGIC {
            return Err(AppError::Crypto);
        }
        let material = dpapi_unprotect(&raw[KEY_FILE_MAGIC.len()..])?;
        if material.len() != 64 {
            return Err(AppError::Crypto);
        }
        let mut dek = [0u8; 32];
        let mut pepper = [0u8; 32];
        dek.copy_from_slice(&material[..32]);
        pepper.copy_from_slice(&material[32..]);
        Ok(KeyVault { dek, pepper })
    }

    /// AES-256-GCM encrypt. Output format: `nonce(12) || ciphertext || tag(16)`.
    pub fn encrypt(&self, plaintext: &[u8]) -> AppResult<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.dek).map_err(|_| AppError::Crypto)?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| AppError::Crypto)?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, blob: &[u8]) -> AppResult<Vec<u8>> {
        if blob.len() < 12 + 16 {
            return Err(AppError::Crypto);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.dek).map_err(|_| AppError::Crypto)?;
        let (nonce, ct) = blob.split_at(12);
        cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| AppError::Crypto)
    }

    /// HMAC-SHA256 with the DPAPI-protected pepper, hex encoded.
    pub fn hmac_hex(&self, data: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.pepper).expect("hmac accepts any key size");
        mac.update(data);
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn pepper(&self) -> &[u8; 32] {
        &self.pepper
    }
}

/// SHA-256 hex digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Cryptographically secure random bytes.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// 32 random bytes, hex encoded (used for link/session tokens).
pub fn random_token_hex() -> String {
    hex::encode(random_bytes(32))
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> AppResult<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| AppError::Crypto)?;
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(out)
    }
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> AppResult<Vec<u8>> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| AppError::Crypto)?;
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(out)
    }
}

#[cfg(not(windows))]
fn dpapi_protect(_data: &[u8]) -> AppResult<Vec<u8>> {
    Err(AppError::NotSupported("DPAPI is only available on Windows".into()))
}

#[cfg(not(windows))]
fn dpapi_unprotect(_data: &[u8]) -> AppResult<Vec<u8>> {
    Err(AppError::NotSupported("DPAPI is only available on Windows".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper_detection() {
        let vault = KeyVault::random();
        let blob = vault.encrypt(b"super secret totp seed").unwrap();
        assert_ne!(blob, b"super secret totp seed");
        assert_eq!(vault.decrypt(&blob).unwrap(), b"super secret totp seed");

        // Nonce is random: two encryptions of the same plaintext differ.
        let blob2 = vault.encrypt(b"super secret totp seed").unwrap();
        assert_ne!(blob, blob2);

        // Tampering with ciphertext fails authentication.
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(vault.decrypt(&tampered).is_err());

        // Wrong key fails.
        let other = KeyVault::random();
        assert!(other.decrypt(&blob).is_err());

        // Truncated blob fails.
        assert!(vault.decrypt(&blob[..10]).is_err());
    }

    #[test]
    fn hmac_is_deterministic_and_key_dependent() {
        let a = KeyVault::random();
        let b = KeyVault::random();
        assert_eq!(a.hmac_hex(b"123456"), a.hmac_hex(b"123456"));
        assert_ne!(a.hmac_hex(b"123456"), a.hmac_hex(b"123457"));
        assert_ne!(a.hmac_hex(b"123456"), b.hmac_hex(b"123456"));
    }

    #[test]
    fn key_file_roundtrip_with_dpapi() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let vault = KeyVault::load_or_create(&path).unwrap();
        let blob = vault.encrypt(b"hello").unwrap();
        let raw = fs::read(&path).unwrap();
        assert!(raw.starts_with(KEY_FILE_MAGIC));
        assert!(!raw.windows(5).any(|w| w == b"hello"));

        let loaded = KeyVault::load_or_create(&path).unwrap();
        assert_eq!(loaded.decrypt(&blob).unwrap(), b"hello");

        // Tampered key file fails closed.
        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        fs::write(&path, bad).unwrap();
        assert!(KeyVault::load_or_create(&path).is_err());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

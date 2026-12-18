use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::db::StoreError;

pub fn load_or_create_key(path: &Path) -> Result<[u8; 32], StoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let bytes = fs::read(path)?;
        if bytes.len() != 32 {
            return Err(StoreError::Bad("master key file is not 32 bytes".into()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(&key)?;
    Ok(key)
}

pub fn seal(key: &[u8; 32], plain: &[u8]) -> Result<(String, String), StoreError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|err| StoreError::Bad(err.to_string()))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plain)
        .map_err(|err| StoreError::Bad(err.to_string()))?;
    Ok((hex::encode(nonce_bytes), hex::encode(ciphertext)))
}

pub fn open(key: &[u8; 32], nonce_hex: &str, cipher_hex: &str) -> Result<Vec<u8>, StoreError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|err| StoreError::Bad(err.to_string()))?;
    let nonce_bytes = hex::decode(nonce_hex).map_err(|err| StoreError::Bad(err.to_string()))?;
    let ciphertext = hex::decode(cipher_hex).map_err(|err| StoreError::Bad(err.to_string()))?;
    if nonce_bytes.len() != 12 {
        return Err(StoreError::Bad("bad nonce".into()));
    }
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| StoreError::Bad("could not decrypt secret".into()))
}

pub fn hash_password(password: &str) -> Result<String, StoreError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| StoreError::Bad(err.to_string()))
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    PasswordHash::new(encoded)
        .ok()
        .and_then(|parsed| {
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .ok()
        })
        .is_some()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("sym_{}", hex::encode(bytes))
}

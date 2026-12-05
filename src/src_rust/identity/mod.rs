//! Your key pairs: key paths, key generation, and loading from the key dir.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use pgp::composed::{
    Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::{hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::types::{CompressionAlgorithm, KeyVersion};
use smallvec::smallvec;

use crate::shared::{Failure, Result};

pub const DEFAULT_IDENTITY: &str = "main";

/// Key dir: `$PQR_DIR`, else `$XDG_CONFIG_HOME/pqr`, else `~/.config/pqr`; files live under `keys/`.
fn keys_dir() -> Result<PathBuf> {
    let base = if let Some(dir) = std::env::var_os("PQR_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(dir)
    } else if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("pqr")
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| Failure::usage("cannot locate the key dir: set PQR_DIR or HOME"))?;
        PathBuf::from(home).join(".config").join("pqr")
    };
    Ok(base.join("keys"))
}

fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(Failure::usage(
            "key names use letters, digits, '_' and '-' only",
        ))
    }
}

fn paths(name: &str) -> Result<(PathBuf, PathBuf)> {
    check_name(name)?;
    let dir = keys_dir()?;
    Ok((
        dir.join(format!("{name}.key")),
        dir.join(format!("{name}.pub")),
    ))
}

/// Generate the fixed profile: v6 key, ML-DSA-65+Ed25519 primary, ML-KEM-768+X25519 encryption subkey.
fn generate(name: &str) -> Result<SignedSecretKey> {
    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlKem768X25519)
        .can_encrypt(EncryptionCaps::All)
        .passphrase(None)
        .build()
        .map_err(|e| Failure::usage(format!("key parameters: {e}")))?;
    let params = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(format!("pqr {name}"))
        .passphrase(None)
        .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
        .preferred_hash_algorithms(smallvec![HashAlgorithm::Sha3_256])
        .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
        .subkey(subkey)
        .build()
        .map_err(|e| Failure::usage(format!("key parameters: {e}")))?;
    params
        .generate(rand::thread_rng())
        .map_err(|e| Failure::usage(format!("key generation failed: {e}")))
}

fn armor_err(e: impl std::fmt::Display) -> Failure {
    Failure::usage(format!("key serialization failed: {e}"))
}

/// Unix: create the file with `mode`, then set it exactly (the umask may have narrowed it).
#[cfg(unix)]
fn write_new(path: &PathBuf, mode: u32, data: &str) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(data.as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Windows has no mode bits; the user profile's ACLs already keep the files private.
#[cfg(not(unix))]
fn write_new(path: &PathBuf, _mode: u32, data: &str) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(data.as_bytes())?;
    Ok(())
}

/// Create the key pair `name` and return its armored public key.
pub fn keygen(name: &str) -> Result<String> {
    let (key_path, pub_path) = paths(name)?;
    if key_path.exists() || pub_path.exists() {
        return Err(Failure::usage(format!(
            "a key named \"{name}\" already exists; keys are never overwritten"
        )));
    }
    let secret = generate(name)?;
    let public = secret.to_public_key();
    let secret_armor = secret.to_armored_string(None.into()).map_err(armor_err)?;
    let public_armor = public.to_armored_string(None.into()).map_err(armor_err)?;
    fs::create_dir_all(key_path.parent().expect("key path has a parent"))?;
    write_new(&key_path, 0o600, &secret_armor)?;
    if let Err(err) = write_new(&pub_path, 0o644, &public_armor) {
        let _ = fs::remove_file(&key_path);
        return Err(err);
    }
    Ok(public_armor)
}

fn missing(name: &str) -> Failure {
    Failure::usage(format!("no key named \"{name}\"; run: pqr keygen"))
}

/// Load the secret key named `name`.
pub fn load_secret(name: &str) -> Result<SignedSecretKey> {
    let (key_path, _) = paths(name)?;
    let data = fs::read(&key_path).map_err(|_| missing(name))?;
    // The rPGP error can echo raw key bytes, so report a fixed message instead.
    let (key, _) = SignedSecretKey::from_reader_single(data.as_slice()).map_err(|_| {
        Failure::usage(format!(
            "cannot read your key file {}: not a valid pqr key",
            key_path.display()
        ))
    })?;
    Ok(key)
}

/// Load the public key named `name`.
pub fn load_public(name: &str) -> Result<SignedPublicKey> {
    let (_, pub_path) = paths(name)?;
    let data = fs::read(&pub_path).map_err(|_| missing(name))?;
    crate::recipient::parse_public(&data)
}

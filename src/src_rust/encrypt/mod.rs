//! Encrypt bytes to a post-quantum recipient (SEIPD v2, AES-256 OCB).

use pgp::composed::{ArmorOptions, MessageBuilder, SignedPublicKey};
use pgp::crypto::{aead::AeadAlgorithm, sym::SymmetricKeyAlgorithm};
use rand::thread_rng;

use crate::recipient;
use crate::shared::{Failure, Result};

/// Return an armored PGP MESSAGE holding `plaintext`, readable only by `to`.
pub fn encrypt(to: &SignedPublicKey, plaintext: &[u8]) -> Result<String> {
    let subkey = recipient::pq_subkey(to)?;
    let mut rng = thread_rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        Default::default(),
    );
    builder
        .encrypt_to_key(&mut rng, subkey)
        .map_err(|e| Failure::usage(format!("encryption failed: {e}")))?;
    builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|e| Failure::usage(format!("encryption failed: {e}")))
}

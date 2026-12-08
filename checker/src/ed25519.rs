//! The checker's ed25519 key: what signs `artifact.hash` and what a consumer
//! re-verifies against `checkerEd25519Pubkey`.
//!
//! A seed is 32 raw bytes, hex-encoded in a file, so the same key can be handed
//! to `add_checker` on-chain and to this binary without any DER wrapping.

use std::path::Path;

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::schema::{hex32, hex_decode, hex_encode};

#[derive(Clone)]
pub struct CheckerKey {
    signing: SigningKey,
}

impl CheckerKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        CheckerKey {
            signing: SigningKey::from_bytes(seed),
        }
    }

    pub fn from_seed_hex(text: &str) -> Result<Self> {
        let seed = hex32(text, "checker seed")?;
        Ok(Self::from_seed(&seed))
    }

    /// Reads a seed from a file that contains one hex line. Comments (`#`) and
    /// blank lines are ignored, so the key file can be self-documenting.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read checker key {}", path.display()))?;
        let seed_line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .ok_or_else(|| anyhow::anyhow!("{} holds no seed", path.display()))?;
        Self::from_seed_hex(seed_line)
            .with_context(|| format!("in checker key {}", path.display()))
    }

    /// 32 bytes from the OS. Not `rand`: one syscall, no dependency.
    ///
    /// `read_exact`, not `fs::read`: `/dev/urandom` is a character device that
    /// never reaches EOF, so reading it to the end blocks forever.
    pub fn generate() -> Result<Self> {
        use std::io::Read;

        let mut seed = [0u8; 32];
        let mut device = std::fs::File::open("/dev/urandom").context("cannot open /dev/urandom")?;
        device
            .read_exact(&mut seed)
            .context("cannot read 32 bytes from /dev/urandom")?;
        Ok(Self::from_seed(&seed))
    }

    pub fn seed_hex(&self) -> String {
        hex_encode(&self.signing.to_bytes())
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn public_hex(&self) -> String {
        hex_encode(&self.public_bytes())
    }

    /// 64-byte detached signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Verifies a detached signature over `message`. Any failure is an error, never
/// a warning: an artifact whose signature does not verify is not an artifact.
pub fn verify(pubkey: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    if signature.len() != 64 {
        bail!("signature must be 64 bytes, got {}", signature.len());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| anyhow::anyhow!("checkerEd25519Pubkey is not a valid key: {e}"))?;
    verifying_key
        .verify(message, &Signature::from_bytes(&sig_bytes))
        .map_err(|e| anyhow::anyhow!("signature does not verify: {e}"))
}

pub fn verify_hex(pubkey_hex: &str, message: &[u8], signature_hex: &str) -> Result<()> {
    let pubkey = hex32(pubkey_hex, "checkerEd25519Pubkey")?;
    let signature = hex_decode(signature_hex.trim()).context("signature is not hex")?;
    verify(&pubkey, message, &signature)
}

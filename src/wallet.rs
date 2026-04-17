//! Deterministic wallets for zkpool notes.
//!
//! A [`Wallet`] is parameterised by a 32-byte master seed. From the seed we
//! derive, per integer index, the `(secret, nullifier)` pair that forms a
//! [`Note`]. The derivation is a BIP32-style "hardened" step implemented with
//! HMAC-SHA-512 over a domain-separated tag, then reduced into the scalar
//! field.
//!
//! This lets a user:
//!   * **Recover** every note they have ever produced from the seed alone.
//!   * **Back-up** cold: stashing the seed (e.g. 12-word mnemonic) is enough.
//!   * **Split duties**: a hot signer only needs the seed, cold storage can
//!     hold the real funds via the same seed but not the spend keys.
//!
//! We also provide a lightweight [`ViewKey`] — a single field element derived
//! from the seed and used in a forthcoming encrypted-memo layer to let the
//! holder *recognise* notes addressed to them without being able to spend.

use ark_bn254::Fr;
use ark_ff::PrimeField;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::note::Note;

type HmacSha512 = Hmac<Sha512>;

/// Domain separation tag for every HMAC-SHA-512 invocation below.
const WALLET_DST: &[u8] = b"zkpool-wallet-v1";

/// 32-byte master seed wrapper that zeros itself on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Seed([u8; 32]);

impl Seed {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Some(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Seed(<redacted>)")
    }
}

/// Deterministic note-derivation wallet.
#[derive(Clone, Debug)]
pub struct Wallet {
    seed: Seed,
}

impl Wallet {
    pub fn from_seed(seed: Seed) -> Self {
        Self { seed }
    }

    /// Deterministically derive the `index`-th note of `value`.
    ///
    /// A caller should use distinct `index` values for distinct notes — two
    /// notes at the same index are bit-identical, which would produce the
    /// same nullifier and be rejected as a double-spend.
    pub fn derive_note(&self, index: u64, value: u64) -> Note {
        let secret = self.derive_scalar(b"secret", index);
        let nullifier = self.derive_scalar(b"nullifier", index);
        Note::new(value, secret, nullifier)
    }

    /// View key — a single scalar that uniquely identifies this wallet to
    /// an outside observer who has been given it. The seed is not recoverable
    /// from the view key (HMAC is one-way under the seed).
    pub fn view_key(&self) -> ViewKey {
        ViewKey(self.derive_scalar(b"view", 0))
    }

    fn derive_scalar(&self, tag: &[u8], index: u64) -> Fr {
        let mut mac = HmacSha512::new_from_slice(self.seed.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(WALLET_DST);
        mac.update(&[0]); // separator
        mac.update(tag);
        mac.update(&[0]);
        mac.update(&index.to_be_bytes());
        let digest = mac.finalize().into_bytes(); // 64 bytes
        Fr::from_le_bytes_mod_order(&digest)
    }
}

/// View key — can recognise a wallet but cannot spend from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewKey(pub Fr);

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed() -> Seed {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        Seed::new(s)
    }

    #[test]
    fn note_derivation_is_deterministic() {
        let w1 = Wallet::from_seed(test_seed());
        let w2 = Wallet::from_seed(test_seed());
        let n1 = w1.derive_note(7, 500);
        let n2 = w2.derive_note(7, 500);
        assert_eq!(n1, n2);
        assert_eq!(n1.commitment(), n2.commitment());
    }

    #[test]
    fn different_indices_give_different_notes() {
        let w = Wallet::from_seed(test_seed());
        let n0 = w.derive_note(0, 100);
        let n1 = w.derive_note(1, 100);
        assert_ne!(n0.secret, n1.secret);
        assert_ne!(n0.nullifier, n1.nullifier);
        assert_ne!(n0.commitment(), n1.commitment());
    }

    #[test]
    fn different_seeds_give_different_view_keys() {
        let w1 = Wallet::from_seed(Seed::new([1u8; 32]));
        let w2 = Wallet::from_seed(Seed::new([2u8; 32]));
        assert_ne!(w1.view_key(), w2.view_key());
    }

    #[test]
    fn seed_is_redacted_in_debug() {
        let s = test_seed();
        let dbg = format!("{s:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains("01"));
    }
}

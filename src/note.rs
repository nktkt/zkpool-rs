//! Private notes.
//!
//! A note carries a value plus two secrets — a random `secret` and a
//! `nullifier`. The public commitment is `Poseidon(value, secret, nullifier)`.
//! On spend, the nullifier is revealed so the pool can detect and reject
//! second spends of the same note.

use ark_bn254::Fr;
use ark_ff::UniformRand;
use rand::Rng;

use crate::poseidon::hash_n;
use crate::zeroize_fr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub value: u64,
    pub secret: Fr,
    pub nullifier: Fr,
}

impl Drop for Note {
    fn drop(&mut self) {
        unsafe { core::ptr::write_volatile(&mut self.value, 0) };
        zeroize_fr(&mut self.secret);
        zeroize_fr(&mut self.nullifier);
    }
}

impl Note {
    pub fn new(value: u64, secret: Fr, nullifier: Fr) -> Self {
        Self {
            value,
            secret,
            nullifier,
        }
    }

    pub fn random<R: Rng>(value: u64, rng: &mut R) -> Self {
        Self {
            value,
            secret: Fr::rand(rng),
            nullifier: Fr::rand(rng),
        }
    }

    pub fn commitment(&self) -> Fr {
        hash_n(&[Fr::from(self.value), self.secret, self.nullifier])
    }

    pub fn value_fr(&self) -> Fr {
        Fr::from(self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn distinct_notes_distinct_commits() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let n1 = Note::random(100, &mut rng);
        let n2 = Note::random(100, &mut rng);
        assert_ne!(n1.commitment(), n2.commitment());
    }

    #[test]
    fn same_inputs_same_commit() {
        let secret = Fr::from(42u64);
        let nullifier = Fr::from(99u64);
        let n1 = Note::new(7, secret, nullifier);
        let n2 = Note::new(7, secret, nullifier);
        assert_eq!(n1.commitment(), n2.commitment());
    }
}

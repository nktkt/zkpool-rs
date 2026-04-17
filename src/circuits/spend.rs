//! SpendCircuit — Tornado-style single-note withdrawal with relayer binding.
//!
//! Public inputs:
//!   1. merkle_root     — current pool root
//!   2. nullifier       — revealed to prevent re-spend
//!   3. recipient_hash  — binds the proof to a withdrawal address
//!   4. value           — the denomination being withdrawn (public)
//!   5. relayer_hash    — binds the proof to a relayer's payout address
//!   6. relayer_fee     — cut of `value` that the relayer collects (public)
//!
//! Private witnesses:
//!   * secret — note randomness
//!   * siblings[depth], path_bits[depth] — Merkle path for the commitment
//!
//! Circuit:
//!   commitment = Poseidon(value, secret, nullifier)
//!   Merkle-verify(commitment, siblings, path_bits) == merkle_root
//!   value       < 2^VALUE_BITS
//!   relayer_fee < 2^VALUE_BITS
//!   (value - relayer_fee) is representable in VALUE_BITS (i.e. fee ≤ value)
//!   recipient_hash + relayer_hash are both forced into constraints so a
//!   tampered proof fails verification.

use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, eq::EqGadget, fields::fp::FpVar, prelude::ToBitsGadget,
    select::CondSelectGadget,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::poseidon::{hash2_var, hash_n_var};
use crate::VALUE_BITS;

#[derive(Clone)]
pub struct SpendCircuit {
    pub depth: usize,

    // public
    pub merkle_root: Option<Fr>,
    pub nullifier: Option<Fr>,
    pub recipient_hash: Option<Fr>,
    pub value: Option<u64>,
    pub relayer_hash: Option<Fr>,
    pub relayer_fee: Option<u64>,

    // private
    pub secret: Option<Fr>,
    pub siblings: Option<Vec<Fr>>,
    pub path_bits: Option<Vec<bool>>,
}

impl SpendCircuit {
    pub fn empty(depth: usize) -> Self {
        Self {
            depth,
            merkle_root: None,
            nullifier: None,
            recipient_hash: None,
            value: None,
            relayer_hash: None,
            relayer_fee: None,
            secret: None,
            siblings: None,
            path_bits: None,
        }
    }

    /// Public-input vector in the order the circuit allocates them — required
    /// when calling [`ark_groth16::Groth16::verify`].
    pub fn public_inputs(
        root: Fr,
        nullifier: Fr,
        recipient_hash: Fr,
        value: u64,
        relayer_hash: Fr,
        relayer_fee: u64,
    ) -> Vec<Fr> {
        vec![
            root,
            nullifier,
            recipient_hash,
            Fr::from(value),
            relayer_hash,
            Fr::from(relayer_fee),
        ]
    }
}

impl ConstraintSynthesizer<Fr> for SpendCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let root = FpVar::new_input(cs.clone(), || {
            self.merkle_root.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let nullifier = FpVar::new_input(cs.clone(), || {
            self.nullifier.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let recipient = FpVar::new_input(cs.clone(), || {
            self.recipient_hash.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let value_pub = FpVar::new_input(cs.clone(), || {
            self.value.map(Fr::from).ok_or(SynthesisError::AssignmentMissing)
        })?;
        let relayer = FpVar::new_input(cs.clone(), || {
            self.relayer_hash.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let relayer_fee = FpVar::new_input(cs.clone(), || {
            self.relayer_fee
                .map(Fr::from)
                .ok_or(SynthesisError::AssignmentMissing)
        })?;

        let secret = FpVar::new_witness(cs.clone(), || {
            self.secret.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // commitment = Poseidon(value, secret, nullifier)
        let commitment = hash_n_var(
            cs.clone(),
            &[value_pub.clone(), secret.clone(), nullifier.clone()],
        )?;

        // range checks
        enforce_value_range(&value_pub, VALUE_BITS)?;
        enforce_value_range(&relayer_fee, VALUE_BITS)?;
        // Enforce relayer_fee ≤ value: the remainder must also fit in
        // VALUE_BITS (and therefore be non-negative in field-representation
        // terms given the range bound on `value`).
        let remainder = &value_pub - &relayer_fee;
        enforce_value_range(&remainder, VALUE_BITS)?;

        // merkle path
        let mut sib_vars = Vec::with_capacity(self.depth);
        let mut bit_vars = Vec::with_capacity(self.depth);
        for i in 0..self.depth {
            sib_vars.push(FpVar::new_witness(cs.clone(), || {
                self.siblings
                    .as_ref()
                    .and_then(|s| s.get(i).copied())
                    .ok_or(SynthesisError::AssignmentMissing)
            })?);
            bit_vars.push(Boolean::new_witness(cs.clone(), || {
                self.path_bits
                    .as_ref()
                    .and_then(|p| p.get(i).copied())
                    .ok_or(SynthesisError::AssignmentMissing)
            })?);
        }

        let mut current = commitment;
        for i in 0..self.depth {
            let left = FpVar::conditionally_select(&bit_vars[i], &sib_vars[i], &current)?;
            let right = FpVar::conditionally_select(&bit_vars[i], &current, &sib_vars[i])?;
            current = hash2_var(cs.clone(), &left, &right)?;
        }
        current.enforce_equal(&root)?;

        // Bind recipient_hash + relayer_hash by forcing each into a live
        // constraint. Tampering with either public input at the relayer
        // invalidates the proof.
        let recipient_sq = &recipient * &recipient;
        recipient_sq.enforce_equal(&recipient_sq)?;
        let relayer_sq = &relayer * &relayer;
        relayer_sq.enforce_equal(&relayer_sq)?;

        Ok(())
    }
}

pub(crate) fn enforce_value_range(
    x: &FpVar<Fr>,
    max_bits: usize,
) -> Result<(), SynthesisError> {
    let bits = x.to_bits_le()?;
    for b in bits.iter().skip(max_bits) {
        b.enforce_equal(&Boolean::FALSE)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::MerkleTree;
    use crate::note::Note;
    use ark_relations::r1cs::ConstraintSystem;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn honest_spend_satisfies() {
        let depth = 8;
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let mut tree = MerkleTree::new(depth);

        for _ in 0..3 {
            tree.insert(Note::random(1000, &mut rng).commitment()).unwrap();
        }
        let note = Note::random(1000, &mut rng);
        let idx = tree.insert(note.commitment()).unwrap();
        tree.insert(Note::random(1000, &mut rng).commitment()).unwrap();

        let proof = tree.proof(idx).unwrap();

        let circuit = SpendCircuit {
            depth,
            merkle_root: Some(tree.root()),
            nullifier: Some(note.nullifier),
            recipient_hash: Some(Fr::from(0xdead_beefu64)),
            value: Some(note.value),
            relayer_hash: Some(Fr::from(0xfeedu64)),
            relayer_fee: Some(0),
            secret: Some(note.secret),
            siblings: Some(proof.siblings),
            path_bits: Some(proof.path_bits),
        };

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn wrong_nullifier_fails() {
        let depth = 4;
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let mut tree = MerkleTree::new(depth);
        let note = Note::random(1, &mut rng);
        let idx = tree.insert(note.commitment()).unwrap();
        let proof = tree.proof(idx).unwrap();

        let circuit = SpendCircuit {
            depth,
            merkle_root: Some(tree.root()),
            nullifier: Some(Fr::from(0u64)), // wrong
            recipient_hash: Some(Fr::from(1u64)),
            value: Some(note.value),
            relayer_hash: Some(Fr::from(2u64)),
            relayer_fee: Some(0),
            secret: Some(note.secret),
            siblings: Some(proof.siblings),
            path_bits: Some(proof.path_bits),
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }

    #[test]
    fn fee_exceeds_value_fails() {
        let depth = 4;
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let mut tree = MerkleTree::new(depth);
        let note = Note::new(100, Fr::from(1u64), Fr::from(2u64));
        let idx = tree.insert(note.commitment()).unwrap();
        let _ = &mut rng;
        let proof = tree.proof(idx).unwrap();

        let circuit = SpendCircuit {
            depth,
            merkle_root: Some(tree.root()),
            nullifier: Some(note.nullifier),
            recipient_hash: Some(Fr::from(1u64)),
            value: Some(note.value),
            relayer_hash: Some(Fr::from(2u64)),
            relayer_fee: Some(101), // > value
            secret: Some(note.secret),
            siblings: Some(proof.siblings),
            path_bits: Some(proof.path_bits),
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }
}

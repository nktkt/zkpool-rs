//! TransferCircuit — shielded 2-in / 2-out transfer with hidden amounts.
//!
//! This is the "JoinSplit-lite" circuit that lets a user consume up to 2
//! existing notes and mint up to 2 new notes whose amounts are *not* revealed
//! on-chain. The only public facts are the nullifiers being spent, the
//! commitments being created, the Merkle root, and the public fee.
//!
//! Public inputs (in this order — must match for verification):
//!   1. merkle_root
//!   2. nullifier_0, nullifier_1
//!   3. output_commitment_0, output_commitment_1
//!   4. fee
//!
//! Private witnesses per input i ∈ {0, 1}:
//!   * input_value_i, input_secret_i, input_nullifier_i
//!   * input_siblings_i[depth], input_path_bits_i[depth]
//!   * input_is_dummy_i (Boolean) — when true the note is ignored
//!
//! Private witnesses per output i ∈ {0, 1}:
//!   * output_value_i, output_secret_i, output_nullifier_i
//!
//! Constraints:
//!   * For each real (non-dummy) input:
//!       - commitment = Poseidon(value, secret, nullifier)
//!       - Merkle-path verifies commitment to merkle_root
//!       - the public nullifier equals the input nullifier
//!   * For each dummy input:
//!       - input_value must be zero (cannot conjure value)
//!   * For each output:
//!       - output_commitment (public) == Poseidon(value, secret, nullifier)
//!   * Range-check every value and fee: value < 2^VALUE_BITS
//!   * Balance: in0 + in1 == out0 + out1 + fee

use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, eq::EqGadget, fields::fp::FpVar,
    fields::FieldVar, select::CondSelectGadget,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::circuits::spend::enforce_value_range;
use crate::poseidon::{hash2_var, hash_n_var};
use crate::{zeroize_fr, VALUE_BITS};

#[derive(Debug, Clone)]
pub struct TransferInputWitness {
    pub value: u64,
    pub secret: Fr,
    pub nullifier: Fr,
    pub siblings: Vec<Fr>,
    pub path_bits: Vec<bool>,
    pub is_dummy: bool,
}

impl Drop for TransferInputWitness {
    fn drop(&mut self) {
        unsafe { core::ptr::write_volatile(&mut self.value, 0) };
        zeroize_fr(&mut self.secret);
        zeroize_fr(&mut self.nullifier);
        for s in self.siblings.iter_mut() {
            zeroize_fr(s);
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferOutputWitness {
    pub value: u64,
    pub secret: Fr,
    pub nullifier: Fr,
}

impl Drop for TransferOutputWitness {
    fn drop(&mut self) {
        unsafe { core::ptr::write_volatile(&mut self.value, 0) };
        zeroize_fr(&mut self.secret);
        zeroize_fr(&mut self.nullifier);
    }
}

#[derive(Clone)]
pub struct TransferCircuit {
    pub depth: usize,

    // public
    pub merkle_root: Option<Fr>,
    pub public_nullifiers: [Option<Fr>; 2],
    pub public_output_commitments: [Option<Fr>; 2],
    pub public_fee: Option<u64>,

    // private
    pub inputs: [Option<TransferInputWitness>; 2],
    pub outputs: [Option<TransferOutputWitness>; 2],
}

impl TransferCircuit {
    pub fn empty(depth: usize) -> Self {
        Self {
            depth,
            merkle_root: None,
            public_nullifiers: [None, None],
            public_output_commitments: [None, None],
            public_fee: None,
            inputs: [None, None],
            outputs: [None, None],
        }
    }

    pub fn public_inputs(
        root: Fr,
        nullifiers: [Fr; 2],
        output_commitments: [Fr; 2],
        fee: u64,
    ) -> Vec<Fr> {
        vec![
            root,
            nullifiers[0],
            nullifiers[1],
            output_commitments[0],
            output_commitments[1],
            Fr::from(fee),
        ]
    }
}

impl ConstraintSynthesizer<Fr> for TransferCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // ---- public inputs ----
        let root = FpVar::new_input(cs.clone(), || {
            self.merkle_root.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let public_nf0 = FpVar::new_input(cs.clone(), || {
            self.public_nullifiers[0].ok_or(SynthesisError::AssignmentMissing)
        })?;
        let public_nf1 = FpVar::new_input(cs.clone(), || {
            self.public_nullifiers[1].ok_or(SynthesisError::AssignmentMissing)
        })?;
        let public_cm0 = FpVar::new_input(cs.clone(), || {
            self.public_output_commitments[0].ok_or(SynthesisError::AssignmentMissing)
        })?;
        let public_cm1 = FpVar::new_input(cs.clone(), || {
            self.public_output_commitments[1].ok_or(SynthesisError::AssignmentMissing)
        })?;
        let fee_fr = FpVar::new_input(cs.clone(), || {
            self.public_fee.map(Fr::from).ok_or(SynthesisError::AssignmentMissing)
        })?;
        enforce_value_range(&fee_fr, VALUE_BITS)?;

        // ---- inputs ----
        let mut input_value_vars: Vec<FpVar<Fr>> = Vec::with_capacity(2);
        for (i, public_nf) in [&public_nf0, &public_nf1].iter().enumerate() {
            let witness = self.inputs[i].as_ref();

            let value_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| Fr::from(w.value))
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            enforce_value_range(&value_var, VALUE_BITS)?;

            let secret_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| w.secret)
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            let nullifier_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| w.nullifier)
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            let is_dummy = Boolean::new_witness(cs.clone(), || {
                witness.map(|w| w.is_dummy)
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;

            // A dummy input must carry zero value.
            // value * is_dummy == 0 is a cheap way to say: is_dummy → value = 0.
            let dummy_as_fp = FpVar::from(is_dummy.clone());
            let prod = &value_var * &dummy_as_fp;
            prod.enforce_equal(&FpVar::zero())?;

            // commitment = Poseidon(value, secret, nullifier)
            let commitment = hash_n_var(
                cs.clone(),
                &[value_var.clone(), secret_var.clone(), nullifier_var.clone()],
            )?;

            // Merkle path
            let mut sib_vars = Vec::with_capacity(self.depth);
            let mut bit_vars = Vec::with_capacity(self.depth);
            for j in 0..self.depth {
                sib_vars.push(FpVar::new_witness(cs.clone(), || {
                    witness
                        .and_then(|w| w.siblings.get(j).copied())
                        .ok_or(SynthesisError::AssignmentMissing)
                })?);
                bit_vars.push(Boolean::new_witness(cs.clone(), || {
                    witness
                        .and_then(|w| w.path_bits.get(j).copied())
                        .ok_or(SynthesisError::AssignmentMissing)
                })?);
            }

            let mut current = commitment.clone();
            for j in 0..self.depth {
                let left = FpVar::conditionally_select(&bit_vars[j], &sib_vars[j], &current)?;
                let right = FpVar::conditionally_select(&bit_vars[j], &current, &sib_vars[j])?;
                current = hash2_var(cs.clone(), &left, &right)?;
            }

            // If this input is real, the computed root must match the public root.
            // If dummy, the constraint is disabled by branching on is_dummy.
            let root_check = FpVar::conditionally_select(&is_dummy, &root, &current)?;
            root_check.enforce_equal(&root)?;

            // Public nullifier must equal the witness nullifier (again only when real).
            let nf_check = FpVar::conditionally_select(&is_dummy, public_nf, &nullifier_var)?;
            nf_check.enforce_equal(public_nf)?;

            input_value_vars.push(value_var);
        }

        // ---- outputs ----
        let mut output_value_vars: Vec<FpVar<Fr>> = Vec::with_capacity(2);
        for (i, public_cm) in [&public_cm0, &public_cm1].iter().enumerate() {
            let witness = self.outputs[i].as_ref();

            let value_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| Fr::from(w.value))
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            enforce_value_range(&value_var, VALUE_BITS)?;

            let secret_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| w.secret)
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            let nullifier_var = FpVar::new_witness(cs.clone(), || {
                witness.map(|w| w.nullifier)
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;

            let commitment = hash_n_var(
                cs.clone(),
                &[value_var.clone(), secret_var, nullifier_var],
            )?;
            commitment.enforce_equal(public_cm)?;

            output_value_vars.push(value_var);
        }

        // ---- balance: in0 + in1 == out0 + out1 + fee ----
        let in_sum = &input_value_vars[0] + &input_value_vars[1];
        let out_sum = &output_value_vars[0] + &output_value_vars[1] + &fee_fr;
        in_sum.enforce_equal(&out_sum)?;

        // Values are each bounded to 2^VALUE_BITS by the range checks above;
        // summing at most three of them stays well below the BN254 scalar
        // modulus, so the balance equation cannot wrap.

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::MerkleTree;
    use crate::note::Note;
    use ark_ff::{UniformRand, Zero};
    use ark_relations::r1cs::ConstraintSystem;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn build_one_input_transfer() -> (TransferCircuit, Fr, [Fr; 2], [Fr; 2], u64) {
        let depth = 6;
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let mut tree = MerkleTree::new(depth);
        // fill a couple of decoys
        for _ in 0..4 {
            tree.insert(Note::random(100, &mut rng).commitment()).unwrap();
        }
        let note = Note::new(1000, Fr::rand(&mut rng), Fr::rand(&mut rng));
        let idx = tree.insert(note.commitment()).unwrap();
        let proof = tree.proof(idx).unwrap();

        // Split 1000 → (700 change) + (295 send) + (5 fee)
        let change = Note::new(700, Fr::rand(&mut rng), Fr::rand(&mut rng));
        let payment = Note::new(295, Fr::rand(&mut rng), Fr::rand(&mut rng));
        let fee = 5u64;

        let out_cms = [change.commitment(), payment.commitment()];
        let nfs = [
            note.nullifier,
            Fr::rand(&mut rng), // dummy nullifier (any value — the real spender picks it)
        ];

        let circuit = TransferCircuit {
            depth,
            merkle_root: Some(tree.root()),
            public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
            public_output_commitments: [Some(out_cms[0]), Some(out_cms[1])],
            public_fee: Some(fee),
            inputs: [
                Some(TransferInputWitness {
                    value: note.value,
                    secret: note.secret,
                    nullifier: note.nullifier,
                    siblings: proof.siblings,
                    path_bits: proof.path_bits,
                    is_dummy: false,
                }),
                Some(TransferInputWitness {
                    value: 0,
                    secret: Fr::zero(),
                    nullifier: nfs[1],
                    siblings: vec![Fr::zero(); depth],
                    path_bits: vec![false; depth],
                    is_dummy: true,
                }),
            ],
            outputs: [
                Some(TransferOutputWitness {
                    value: change.value,
                    secret: change.secret,
                    nullifier: change.nullifier,
                }),
                Some(TransferOutputWitness {
                    value: payment.value,
                    secret: payment.secret,
                    nullifier: payment.nullifier,
                }),
            ],
        };
        (circuit, tree.root(), nfs, out_cms, fee)
    }

    #[test]
    fn transfer_satisfied() {
        let (circuit, _, _, _, _) = build_one_input_transfer();
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn balance_violation_fails() {
        let (mut circuit, _, _, _, _) = build_one_input_transfer();
        // Mutate one output value — balance breaks.
        if let Some(out) = circuit.outputs[0].as_mut() {
            out.value += 1;
        }
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }
}

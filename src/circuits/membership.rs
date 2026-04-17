//! MembershipCircuit — prove knowledge of a leaf that sits at `merkle_root`.
//!
//! Public inputs:  merkle_root
//! Private witnesses: leaf, siblings[depth], path_bits[depth]

use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, eq::EqGadget, fields::fp::FpVar,
    select::CondSelectGadget,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::poseidon::hash2_var;

#[derive(Clone)]
pub struct MembershipCircuit {
    pub depth: usize,
    pub merkle_root: Option<Fr>,
    pub leaf: Option<Fr>,
    pub siblings: Option<Vec<Fr>>,
    pub path_bits: Option<Vec<bool>>,
}

impl MembershipCircuit {
    /// Build an empty shape for trusted setup. Witness values are None.
    pub fn empty(depth: usize) -> Self {
        Self {
            depth,
            merkle_root: None,
            leaf: None,
            siblings: None,
            path_bits: None,
        }
    }
}

impl ConstraintSynthesizer<Fr> for MembershipCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let root = FpVar::new_input(cs.clone(), || {
            self.merkle_root.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let leaf = FpVar::new_witness(cs.clone(), || {
            self.leaf.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let mut sibling_vars = Vec::with_capacity(self.depth);
        let mut bit_vars = Vec::with_capacity(self.depth);
        for i in 0..self.depth {
            let sib = FpVar::new_witness(cs.clone(), || {
                self.siblings
                    .as_ref()
                    .and_then(|s| s.get(i).copied())
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            let bit = Boolean::new_witness(cs.clone(), || {
                self.path_bits
                    .as_ref()
                    .and_then(|p| p.get(i).copied())
                    .ok_or(SynthesisError::AssignmentMissing)
            })?;
            sibling_vars.push(sib);
            bit_vars.push(bit);
        }

        let mut current = leaf;
        for i in 0..self.depth {
            let sib = &sibling_vars[i];
            let bit = &bit_vars[i];
            let left = FpVar::conditionally_select(bit, sib, &current)?;
            let right = FpVar::conditionally_select(bit, &current, sib)?;
            current = hash2_var(cs.clone(), &left, &right)?;
        }
        current.enforce_equal(&root)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::MerkleTree;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn satisfied_for_valid_path() {
        let depth = 6;
        let mut tree = MerkleTree::new(depth);
        for v in 1u64..=10 {
            tree.insert(Fr::from(v)).unwrap();
        }
        let proof = tree.proof(4).unwrap();
        let circuit = MembershipCircuit {
            depth,
            merkle_root: Some(tree.root()),
            leaf: Some(Fr::from(5u64)),
            siblings: Some(proof.siblings),
            path_bits: Some(proof.path_bits),
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn fails_for_wrong_leaf() {
        let depth = 6;
        let mut tree = MerkleTree::new(depth);
        for v in 1u64..=10 {
            tree.insert(Fr::from(v)).unwrap();
        }
        let proof = tree.proof(4).unwrap();
        let circuit = MembershipCircuit {
            depth,
            merkle_root: Some(tree.root()),
            leaf: Some(Fr::from(999u64)),
            siblings: Some(proof.siblings),
            path_bits: Some(proof.path_bits),
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }
}

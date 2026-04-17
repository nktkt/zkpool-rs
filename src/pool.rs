//! In-memory pool state: commitment tree plus a set of spent nullifiers.
//!
//! This is the "contract state" that a production deployment would keep
//! on-chain. It is intentionally minimal: inserts commitments, records
//! nullifiers, and verifies Groth16 proofs for spends and transfers.

use std::collections::HashSet;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use serde::{Deserialize, Serialize};

use crate::circuits::{SpendCircuit, TransferCircuit};
use crate::merkle::{MerkleProof, MerkleTree};
use crate::params::{self, CircuitParams};
use crate::{Error, Proof, Result, TREE_DEPTH};

/// Wrap Fr in a newtype so we can put it in a HashSet (Fr itself is PartialEq+Eq
/// but does not impl Hash).
#[derive(Clone, Debug)]
struct NullifierKey(Vec<u8>);

impl NullifierKey {
    fn from_fr(nf: Fr) -> Self {
        let bytes = nf.into_bigint().to_bytes_le();
        Self(bytes)
    }
}

impl PartialEq for NullifierKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for NullifierKey {}
impl std::hash::Hash for NullifierKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

pub struct Pool {
    pub tree: MerkleTree,
    spent: HashSet<NullifierKey>,
    spend_params: CircuitParams,
    transfer_params: CircuitParams,
}

pub struct DepositReceipt {
    pub leaf_index: usize,
    pub commitment: Fr,
    pub root: Fr,
}

impl Pool {
    pub fn new(spend_params: CircuitParams, transfer_params: CircuitParams) -> Self {
        Pool {
            tree: MerkleTree::new(TREE_DEPTH),
            spent: HashSet::new(),
            spend_params,
            transfer_params,
        }
    }

    pub fn with_depth(
        depth: usize,
        spend_params: CircuitParams,
        transfer_params: CircuitParams,
    ) -> Self {
        Pool {
            tree: MerkleTree::new(depth),
            spent: HashSet::new(),
            spend_params,
            transfer_params,
        }
    }

    pub fn root(&self) -> Fr {
        self.tree.root()
    }

    pub fn depth(&self) -> usize {
        self.tree.depth
    }

    pub fn spent_count(&self) -> usize {
        self.spent.len()
    }

    pub fn is_spent(&self, nullifier: &Fr) -> bool {
        self.spent.contains(&NullifierKey::from_fr(*nullifier))
    }

    pub fn merkle_proof(&self, leaf_index: usize) -> Result<MerkleProof> {
        Ok(self.tree.proof(leaf_index)?)
    }

    /// Record a commitment in the pool tree. In a real deployment this would
    /// be called after verifying that the depositor funded the pool on-chain.
    pub fn deposit(&mut self, commitment: Fr) -> Result<DepositReceipt> {
        let leaf_index = self.tree.insert(commitment)?;
        Ok(DepositReceipt {
            leaf_index,
            commitment,
            root: self.tree.root(),
        })
    }

    /// Accept a spend proof: verify the Groth16 proof against the recorded
    /// root, reject if the nullifier was already used, then mark it spent.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_spend(
        &mut self,
        root: Fr,
        nullifier: Fr,
        recipient_hash: Fr,
        value: u64,
        relayer_hash: Fr,
        relayer_fee: u64,
        proof: &Proof<crate::Bn254>,
    ) -> Result<()> {
        if root != self.root() {
            return Err(Error::Protocol("spend proof root does not match pool root".into()));
        }
        if self.is_spent(&nullifier) {
            return Err(Error::DoubleSpend);
        }
        let public = SpendCircuit::public_inputs(
            root,
            nullifier,
            recipient_hash,
            value,
            relayer_hash,
            relayer_fee,
        );
        params::verify(&self.spend_params, &public, proof)?;
        self.spent.insert(NullifierKey::from_fr(nullifier));
        Ok(())
    }

    /// Accept a transfer proof: verify, ensure no nullifier is reused, insert
    /// the new output commitments, record the nullifiers spent.
    pub fn apply_transfer(
        &mut self,
        root: Fr,
        nullifiers: [Fr; 2],
        output_commitments: [Fr; 2],
        fee: u64,
        proof: &Proof<crate::Bn254>,
    ) -> Result<[usize; 2]> {
        if root != self.root() {
            return Err(Error::Protocol("transfer proof root does not match pool root".into()));
        }
        // Nullifiers must be fresh (and distinct from each other when both real).
        for nf in &nullifiers {
            if self.is_spent(nf) {
                return Err(Error::DoubleSpend);
            }
        }
        if nullifiers[0] == nullifiers[1] {
            // Either both real (illegal) or dummy duplication. We cannot tell
            // from outside, but distinct nullifiers is a cheap sanity check
            // since the circuit forces real nullifiers to each be unique.
            // Allow it only when it looks like a dummy second input — but we
            // can't distinguish here. Be conservative and reject.
            return Err(Error::Protocol("duplicate nullifier in transfer".into()));
        }
        let public =
            TransferCircuit::public_inputs(root, nullifiers, output_commitments, fee);
        params::verify(&self.transfer_params, &public, proof)?;

        for nf in nullifiers {
            self.spent.insert(NullifierKey::from_fr(nf));
        }
        let idx0 = self.tree.insert(output_commitments[0])?;
        let idx1 = self.tree.insert(output_commitments[1])?;
        Ok([idx0, idx1])
    }

    /// Produce a serializable snapshot of the pool state. This captures the
    /// full leaf history (in insertion order, so the Merkle tree can be
    /// rebuilt bit-for-bit) plus the set of spent nullifiers. Circuit keys
    /// are not included — they are expected to be managed out-of-band.
    pub fn snapshot(&self) -> PoolState {
        let leaves = self
            .tree
            .leaves_iter()
            .map(fr_to_hex_be)
            .collect();
        // Reconstruct each nullifier as Fr from the LE bytes we stored, then
        // emit it as BE hex so that snapshot files use a single encoding.
        let mut nullifiers: Vec<String> = self
            .spent
            .iter()
            .map(|n| {
                let nf = Fr::from_le_bytes_mod_order(&n.0);
                fr_to_hex_be(&nf)
            })
            .collect();
        nullifiers.sort(); // stable snapshot order
        PoolState {
            depth: self.tree.depth as u32,
            leaves,
            nullifiers,
        }
    }

    /// Restore a `Pool` from a `PoolState` plus the circuit keys.
    pub fn from_state(
        state: &PoolState,
        spend_params: CircuitParams,
        transfer_params: CircuitParams,
    ) -> Result<Self> {
        let mut tree = MerkleTree::new(state.depth as usize);
        for (i, hex) in state.leaves.iter().enumerate() {
            let leaf = fr_from_hex_be(hex)
                .map_err(|e| Error::Protocol(format!("leaf {i}: {e}")))?;
            tree.insert(leaf)?;
        }
        let mut spent = HashSet::new();
        for (i, hex) in state.nullifiers.iter().enumerate() {
            let nf = fr_from_hex_be(hex)
                .map_err(|e| Error::Protocol(format!("nullifier {i}: {e}")))?;
            spent.insert(NullifierKey::from_fr(nf));
        }
        Ok(Self {
            tree,
            spent,
            spend_params,
            transfer_params,
        })
    }
}

/// Serializable pool-state snapshot. JSON-friendly: everything hex.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolState {
    pub depth: u32,
    /// Commitment leaves in insertion order (hex, big-endian).
    pub leaves: Vec<String>,
    /// Spent nullifiers, sorted, as hex big-endian Fr — same encoding as
    /// `leaves` so snapshot files use a single representation.
    #[serde(default)]
    pub nullifiers: Vec<String>,
}

fn fr_to_hex_be(x: &Fr) -> String {
    format!("0x{}", hex::encode(x.into_bigint().to_bytes_be()))
}

fn fr_from_hex_be(s: &str) -> std::result::Result<Fr, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad hex: {e}"))?;
    Ok(Fr::from_be_bytes_mod_order(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::Note;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn dummy_params() -> (CircuitParams, CircuitParams) {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5eed);
        let spend = params::setup_spend(6, &mut rng).unwrap();
        let transfer = params::setup_transfer(6, &mut rng).unwrap();
        (spend, transfer)
    }

    #[test]
    fn pool_state_roundtrip_preserves_root_and_spent_set() {
        let (spend, transfer) = dummy_params();
        let mut pool = Pool::with_depth(6, spend.clone(), transfer.clone());

        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let n1 = Note::random(100, &mut rng);
        let n2 = Note::random(200, &mut rng);
        let n3 = Note::random(300, &mut rng);
        pool.deposit(n1.commitment()).unwrap();
        pool.deposit(n2.commitment()).unwrap();
        pool.deposit(n3.commitment()).unwrap();

        // Fake a spent nullifier directly (no proof required for this test).
        pool.spent.insert(NullifierKey::from_fr(n2.nullifier));

        let snap = pool.snapshot();
        let restored = Pool::from_state(&snap, spend, transfer).unwrap();
        assert_eq!(restored.root(), pool.root());
        assert_eq!(restored.spent_count(), pool.spent_count());
        assert!(restored.is_spent(&n2.nullifier));
        assert!(!restored.is_spent(&n1.nullifier));
    }

    #[test]
    fn pool_state_json_round_trip() {
        let (spend, transfer) = dummy_params();
        let mut pool = Pool::with_depth(6, spend.clone(), transfer.clone());
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for _ in 0..5 {
            pool.deposit(Note::random(1, &mut rng).commitment()).unwrap();
        }
        let snap = pool.snapshot();
        let json = serde_json::to_string_pretty(&snap).unwrap();
        let back: PoolState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.depth, snap.depth);
        assert_eq!(back.leaves, snap.leaves);
        assert_eq!(back.nullifiers, snap.nullifiers);
    }
}

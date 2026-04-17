//! Incremental Merkle tree of fixed depth, using Poseidon(left, right).
//!
//! Leaves are stored densely and appended left-to-right. Empty slots hash as
//! a cached "empty-subtree" value at each level, so the root can be computed
//! over partially-filled trees.

use ark_bn254::Fr;
use ark_ff::Zero;

use crate::poseidon::hash2;

#[derive(Debug, thiserror::Error)]
pub enum MerkleError {
    #[error("merkle tree is full")]
    TreeFull,
    #[error("leaf index {0} out of range")]
    IndexOutOfRange(usize),
    #[error("invalid proof: siblings/bits length mismatch")]
    MalformedProof,
}

#[derive(Clone)]
pub struct MerkleTree {
    pub depth: usize,
    leaves: Vec<Fr>,
    /// `nodes[level]` has the dense prefix of non-empty nodes at that level.
    /// `nodes[0]` is unused; use `leaves` instead.
    nodes: Vec<Vec<Fr>>,
    /// `empty[i]` = value of an empty subtree rooted at level i.
    empty: Vec<Fr>,
}

impl MerkleTree {
    pub fn new(depth: usize) -> Self {
        assert!(depth >= 1, "tree depth must be ≥ 1");
        let mut empty = Vec::with_capacity(depth + 1);
        empty.push(Fr::zero());
        for i in 0..depth {
            let h = hash2(empty[i], empty[i]);
            empty.push(h);
        }
        let nodes = (0..=depth).map(|_| Vec::new()).collect();
        MerkleTree {
            depth,
            leaves: Vec::new(),
            nodes,
            empty,
        }
    }

    pub fn capacity(&self) -> usize {
        1usize << self.depth
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn empty_value_at(&self, level: usize) -> Fr {
        self.empty[level]
    }

    /// Iterate over all inserted leaves in insertion order.
    pub fn leaves_iter(&self) -> impl Iterator<Item = &Fr> {
        self.leaves.iter()
    }

    pub fn root(&self) -> Fr {
        self.node_at(self.depth, 0)
    }

    fn node_at(&self, level: usize, index: usize) -> Fr {
        if level == 0 {
            self.leaves.get(index).copied().unwrap_or(self.empty[0])
        } else {
            self.nodes[level]
                .get(index)
                .copied()
                .unwrap_or(self.empty[level])
        }
    }

    /// Append a leaf. Returns its index in the tree.
    pub fn insert(&mut self, leaf: Fr) -> std::result::Result<usize, MerkleError> {
        if self.leaves.len() >= self.capacity() {
            return Err(MerkleError::TreeFull);
        }
        let idx = self.leaves.len();
        self.leaves.push(leaf);
        self.update_path(idx);
        Ok(idx)
    }

    fn update_path(&mut self, leaf_idx: usize) {
        let mut idx = leaf_idx;
        for level in 1..=self.depth {
            let parent_idx = idx / 2;
            let left = self.node_at(level - 1, parent_idx * 2);
            let right = self.node_at(level - 1, parent_idx * 2 + 1);
            let parent = hash2(left, right);
            let row = &mut self.nodes[level];
            if row.len() <= parent_idx {
                row.resize(parent_idx + 1, self.empty[level]);
            }
            row[parent_idx] = parent;
            idx = parent_idx;
        }
    }

    /// Produce a Merkle proof for the leaf at `leaf_idx`.
    pub fn proof(&self, leaf_idx: usize) -> std::result::Result<MerkleProof, MerkleError> {
        if leaf_idx >= self.leaves.len() {
            return Err(MerkleError::IndexOutOfRange(leaf_idx));
        }
        let mut siblings = Vec::with_capacity(self.depth);
        let mut path_bits = Vec::with_capacity(self.depth);
        let mut idx = leaf_idx;
        for level in 0..self.depth {
            let is_right = idx % 2 == 1;
            let sibling_idx = if is_right { idx - 1 } else { idx + 1 };
            siblings.push(self.node_at(level, sibling_idx));
            path_bits.push(is_right);
            idx /= 2;
        }
        Ok(MerkleProof {
            leaf_index: leaf_idx,
            siblings,
            path_bits,
        })
    }
}

#[derive(Debug, Clone)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub siblings: Vec<Fr>,
    /// `path_bits[i]` = true when the current node is the *right* child at
    /// level i — i.e. the sibling is on the left.
    pub path_bits: Vec<bool>,
}

impl MerkleProof {
    pub fn verify(&self, leaf: Fr, root: Fr) -> bool {
        if self.siblings.len() != self.path_bits.len() {
            return false;
        }
        let mut current = leaf;
        for (sib, &is_right) in self.siblings.iter().zip(self.path_bits.iter()) {
            current = if is_right {
                hash2(*sib, current)
            } else {
                hash2(current, *sib)
            };
        }
        current == root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_has_stable_root() {
        let t1 = MerkleTree::new(10);
        let t2 = MerkleTree::new(10);
        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn insert_and_prove() {
        let mut tree = MerkleTree::new(8);
        let leaves: Vec<Fr> = (1..=20u64).map(Fr::from).collect();
        for leaf in &leaves {
            tree.insert(*leaf).unwrap();
        }
        let root = tree.root();
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            assert!(proof.verify(*leaf, root), "proof at index {i} failed");
        }
    }

    #[test]
    fn wrong_leaf_fails() {
        let mut tree = MerkleTree::new(4);
        tree.insert(Fr::from(1u64)).unwrap();
        tree.insert(Fr::from(2u64)).unwrap();
        let proof = tree.proof(0).unwrap();
        assert!(!proof.verify(Fr::from(99u64), tree.root()));
    }
}

//! zkpool — Anonymous payment primitive built on Groth16.
//!
//! This crate packages the circuits and protocol state needed to run a
//! Tornado/Zcash-style shielded pool on top of BN254:
//!
//!   * [`poseidon`] — a deterministic Poseidon hash (native + R1CS gadget)
//!   * [`merkle`]   — an incremental, fixed-depth Merkle tree of commitments
//!   * [`note`]     — the private note type and its commitment
//!   * [`circuits`] — three Groth16 circuits:
//!       - [`circuits::MembershipCircuit`]: prove a leaf is in the tree
//!       - [`circuits::SpendCircuit`]: prove an unspent note + reveal a nullifier
//!       - [`circuits::TransferCircuit`]: 2-in/2-out shielded transfer with balance preservation
//!   * [`pool`]     — in-memory pool state (tree + spent nullifier set)
//!   * [`params`]   — Groth16 setup, proof and verification key helpers
//!
//! # Production notes
//!
//! The Poseidon parameters in [`poseidon::config`] are deterministic and
//! well-sized (t=3, 8 full + 57 partial rounds, α=5) but are **not** the
//! Circom/Ethereum "poseidon-bn254" constants. For on-chain interop, swap
//! [`poseidon::build_config`] to load Circom-compatible constants.
//!
//! Setup in [`params::setup`] uses [`ark_groth16::Groth16::circuit_specific_setup`]
//! with a local RNG. For production, replace this with a keypair obtained from
//! a Powers-of-Tau ceremony plus a Phase-2 circuit-specific ceremony.

pub mod circuits;
pub mod merkle;
pub mod note;
pub mod params;
pub mod pool;
pub mod poseidon;
pub mod wallet;

pub use ark_bn254::{Bn254, Fr};
pub use ark_groth16::{Groth16, Proof};
pub use ark_snark::SNARK;

/// Default Merkle-tree depth. 2^20 ≈ 1M notes — plenty for an anonymity set.
pub const TREE_DEPTH: usize = 20;

/// Max bit-width of shielded values. 64 bits avoids overflow when summing
/// up to a few dozen notes in a single transfer circuit.
pub const VALUE_BITS: usize = 64;

/// Library error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("merkle error: {0}")]
    Merkle(#[from] merkle::MerkleError),

    #[error("synthesis error: {0}")]
    Synthesis(#[from] ark_relations::r1cs::SynthesisError),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("nullifier already spent")]
    DoubleSpend,

    #[error("proof verification failed")]
    InvalidProof,

    #[error("serialization error: {0}")]
    Serialization(#[from] ark_serialize::SerializationError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Best-effort zeroization of a field element.
///
/// Why: `Fr` is `Copy` and holds secret material in memory; a plain `= Fr::zero()`
/// assignment can be elided by the optimizer when no subsequent read exists.
/// `write_volatile` prevents that elision so dropped secrets actually leave RAM.
#[inline]
pub(crate) fn zeroize_fr(x: &mut Fr) {
    use ark_ff::Zero;
    unsafe { core::ptr::write_volatile(x, Fr::zero()) };
}

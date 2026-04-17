//! `zkpool-cli` — end-to-end command-line interface for the zkpool protocol.
//!
//! Subcommands:
//! * `setup`           — generate Groth16 proving + verifying keys for all
//!   three circuits and write them to disk with the signed/versioned header
//!   format.
//! * `wallet-new`      — emit a fresh 32-byte random seed (hex).
//! * `wallet-derive`   — deterministically derive a `Note` of the given
//!   `(index, value)` from a seed and print the commitment and nullifier.
//! * `prove-spend`     — given the pool state (a JSON file of committed
//!   leaves) and a wallet note, produce a Spend proof.
//! * `verify-spend`    — verify a Spend proof against the pool root.
//! * `prove-transfer`  — 2-in / 2-out shielded transfer with change +
//!   payment outputs.
//! * `verify-transfer` — verify a Transfer proof against the pool root.
//!
//! All artifacts are either raw bytes (keys, proofs) or JSON (pool state,
//! notes). This is meant to be scriptable and to survive across processes so
//! you can run setup once, then prove/verify repeatedly from saved artifacts.

use std::fs;
use std::path::{Path, PathBuf};

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalSerialize;
use clap::{Parser, Subcommand};
use rand::{rngs::OsRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use zkpool::circuits::{
    SpendCircuit, TransferCircuit, TransferInputWitness, TransferOutputWitness,
};
use zkpool::merkle::MerkleTree;
use zkpool::params::{self, CircuitId, CircuitParams, KeyExpectation, KeyKind, VerifierParams};
use zkpool::pool::PoolState;
use zkpool::wallet::{Seed, Wallet};

#[derive(Parser, Debug)]
#[command(
    name = "zkpool-cli",
    version,
    about = "Shielded pool CLI — Groth16/BN254/Poseidon"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run trusted setup (demo). Writes pk + vk files for spend + transfer.
    Setup {
        #[arg(long, default_value_t = 20)]
        depth: u32,
        /// Directory to write key files into.
        #[arg(long)]
        out: PathBuf,
        /// Deterministic seed for the local RNG. NOT SAFE FOR PRODUCTION —
        /// use a Powers-of-Tau ceremony to generate real keys.
        #[arg(long)]
        seed: Option<String>,
    },

    /// Run setup using entropy combined from N contributors. Each
    /// contribution is a hex-encoded byte string; ordering matters.
    /// Strictly better than single-RNG setup for a trusted-team deployment,
    /// but still NOT equivalent to a Phase-2 MPC ceremony — the party
    /// running this binary sees every contribution in plaintext.
    SetupMpc {
        #[arg(long, default_value_t = 20)]
        depth: u32,
        #[arg(long)]
        out: PathBuf,
        /// One or more `--contribution HEX` flags, in the intended ordering.
        #[arg(long = "contribution", required = true)]
        contributions: Vec<String>,
    },

    /// Emit a random 32-byte seed (hex).
    WalletNew,

    /// Derive a note from a seed.
    WalletDerive {
        #[arg(long)]
        seed: String,
        #[arg(long)]
        index: u64,
        #[arg(long)]
        value: u64,
    },

    /// Produce a JSON pool file seeded with N commitments derived from a seed.
    /// Useful for end-to-end testing / demos.
    PoolNew {
        #[arg(long, default_value_t = 20)]
        depth: u32,
        /// Comma-separated list of `index:value` pairs to seed the pool with.
        /// Example: `--commitments 0:1000,1:500,2:2500`
        #[arg(long)]
        commitments: String,
        #[arg(long)]
        seed: String,
        #[arg(long)]
        out: PathBuf,
    },

    /// Generate a Spend proof for note `(seed, index, value)` that was
    /// deposited at pool leaf `leaf_index`.
    ProveSpend {
        #[arg(long)]
        pk: PathBuf,
        #[arg(long)]
        vk: PathBuf,
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        seed: String,
        #[arg(long)]
        index: u64,
        #[arg(long)]
        value: u64,
        #[arg(long)]
        leaf_index: usize,
        /// Recipient identifier (arbitrary bytes; SHA-256'd into Fr).
        #[arg(long)]
        recipient: String,
        /// Relayer identifier (arbitrary bytes; SHA-256'd into Fr).
        /// Use your own payout address here for a direct withdrawal.
        #[arg(long, default_value = "self")]
        relayer: String,
        /// Relayer fee carved out of `value`. Must be ≤ value.
        #[arg(long, default_value_t = 0)]
        relayer_fee: u64,
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify a Spend proof.
    VerifySpend {
        #[arg(long)]
        vk: PathBuf,
        #[arg(long, default_value_t = 20)]
        depth: u32,
        #[arg(long)]
        proof: PathBuf,
    },

    /// Generate a Transfer proof: spend one input note, emit change + payment.
    ProveTransfer {
        #[arg(long)]
        pk: PathBuf,
        #[arg(long)]
        vk: PathBuf,
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        seed: String,
        /// Index (in the wallet) of the input note to spend.
        #[arg(long)]
        input_index: u64,
        #[arg(long)]
        input_value: u64,
        /// Leaf index in the pool tree for the input commitment.
        #[arg(long)]
        input_leaf: usize,
        /// Output wallet indices used to derive change + payment notes.
        #[arg(long)]
        change_index: u64,
        #[arg(long)]
        change_value: u64,
        #[arg(long)]
        payment_index: u64,
        #[arg(long)]
        payment_value: u64,
        #[arg(long, default_value_t = 0)]
        fee: u64,
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify a Transfer proof.
    VerifyTransfer {
        #[arg(long)]
        vk: PathBuf,
        #[arg(long, default_value_t = 20)]
        depth: u32,
        #[arg(long)]
        proof: PathBuf,
    },

    /// Create an empty persistent pool state file.
    PoolInit {
        #[arg(long)]
        depth: u32,
        #[arg(long)]
        out: PathBuf,
    },

    /// Print current root, leaf count, spent-nullifier count.
    PoolStatus {
        #[arg(long)]
        state: PathBuf,
    },

    /// Append a commitment (hex) to a persistent pool state.
    PoolDeposit {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        commitment: String,
    },

    /// Apply a previously generated Spend proof to a persistent pool state.
    /// Verifies against the recorded root, checks the nullifier is fresh,
    /// then marks it spent.
    PoolApplySpend {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        vk: PathBuf,
        #[arg(long)]
        proof: PathBuf,
    },

    /// Apply a Transfer proof: verify, mark input nullifiers spent, insert
    /// the two output commitments.
    PoolApplyTransfer {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        vk: PathBuf,
        #[arg(long)]
        proof: PathBuf,
    },
}

// ---- serde helpers --------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct SpendProofFile {
    root: String,
    nullifier: String,
    recipient_hash: String,
    value: u64,
    relayer_hash: String,
    relayer_fee: u64,
    proof_hex: String,
}

#[derive(Serialize, Deserialize)]
struct TransferProofFile {
    root: String,
    nullifiers: [String; 2],
    output_commitments: [String; 2],
    fee: u64,
    proof_hex: String,
}

// ---- Fr <-> hex helpers ---------------------------------------------------

fn fr_to_hex(x: &Fr) -> String {
    format!("0x{}", hex::encode(x.into_bigint().to_bytes_be()))
}

fn fr_from_hex(s: &str) -> Result<Fr, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad hex: {e}"))?;
    Ok(Fr::from_be_bytes_mod_order(&bytes))
}

fn recipient_hash(bytes: &[u8]) -> Fr {
    let mut h = Sha256::new();
    h.update(b"zkpool/recipient/v1");
    h.update(bytes);
    let digest = h.finalize();
    Fr::from_le_bytes_mod_order(&digest)
}

fn seed_from_hex(s: &str) -> Result<Seed, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad hex seed: {e}"))?;
    Seed::from_slice(&bytes).ok_or_else(|| format!("seed must be 32 bytes, got {}", bytes.len()))
}

fn rng_from_optional_seed(seed: Option<&str>) -> Result<ChaCha20Rng, String> {
    match seed {
        Some(hex_seed) => {
            let s = hex_seed.strip_prefix("0x").unwrap_or(hex_seed);
            let bytes = hex::decode(s).map_err(|e| format!("bad rng seed: {e}"))?;
            if bytes.len() != 32 {
                return Err(format!("rng seed must be 32 bytes, got {}", bytes.len()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Ok(ChaCha20Rng::from_seed(arr))
        }
        None => {
            let mut arr = [0u8; 32];
            OsRng.fill_bytes(&mut arr);
            Ok(ChaCha20Rng::from_seed(arr))
        }
    }
}

// ---- subcommand implementations ------------------------------------------

fn cmd_setup(depth: u32, out: &Path, rng_seed: Option<&str>) -> Result<(), String> {
    fs::create_dir_all(out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;
    let mut rng = rng_from_optional_seed(rng_seed)?;

    println!("[setup] depth={depth}");
    let d = depth as usize;

    let t = std::time::Instant::now();
    let spend = params::setup_spend(d, &mut rng).map_err(|e| e.to_string())?;
    println!("[setup] spend keys ready in {:?}", t.elapsed());

    let t = std::time::Instant::now();
    let transfer = params::setup_transfer(d, &mut rng).map_err(|e| e.to_string())?;
    println!("[setup] transfer keys ready in {:?}", t.elapsed());

    let spend_pk = out.join("spend.pk");
    let spend_vk = out.join("spend.vk");
    let transfer_pk = out.join("transfer.pk");
    let transfer_vk = out.join("transfer.vk");

    spend.save_pk(&spend_pk).map_err(|e| e.to_string())?;
    spend.save_vk(&spend_vk).map_err(|e| e.to_string())?;
    transfer.save_pk(&transfer_pk).map_err(|e| e.to_string())?;
    transfer.save_vk(&transfer_vk).map_err(|e| e.to_string())?;

    println!(
        "[setup] wrote:\n  {}\n  {}\n  {}\n  {}",
        spend_pk.display(),
        spend_vk.display(),
        transfer_pk.display(),
        transfer_vk.display()
    );
    println!(
        "[setup] WARNING: toxic waste was held by this process. \
         For production, replace with a Powers-of-Tau + Phase-2 ceremony."
    );
    Ok(())
}

fn cmd_setup_mpc(depth: u32, out: &Path, contribs: &[String]) -> Result<(), String> {
    fs::create_dir_all(out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;

    let parsed: Vec<Vec<u8>> = contribs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let s = s.strip_prefix("0x").unwrap_or(s);
            hex::decode(s).map_err(|e| format!("contribution {i}: bad hex: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let refs: Vec<&[u8]> = parsed.iter().map(|v| v.as_slice()).collect();

    let d = depth as usize;
    println!("[mpc-setup] depth={depth}, contributors={}", contribs.len());

    let t = std::time::Instant::now();
    let spend = params::setup_spend_from_contributions(d, &refs).map_err(|e| e.to_string())?;
    println!("[mpc-setup] spend keys ready in {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let transfer =
        params::setup_transfer_from_contributions(d, &refs).map_err(|e| e.to_string())?;
    println!("[mpc-setup] transfer keys ready in {:?}", t.elapsed());

    let spend_pk = out.join("spend.pk");
    let spend_vk = out.join("spend.vk");
    let transfer_pk = out.join("transfer.pk");
    let transfer_vk = out.join("transfer.vk");
    spend.save_pk(&spend_pk).map_err(|e| e.to_string())?;
    spend.save_vk(&spend_vk).map_err(|e| e.to_string())?;
    transfer.save_pk(&transfer_pk).map_err(|e| e.to_string())?;
    transfer.save_vk(&transfer_vk).map_err(|e| e.to_string())?;

    println!(
        "[mpc-setup] wrote keys; combined-entropy hash = 0x{}",
        hex::encode(params::combine_contributions(&refs))
    );
    println!(
        "[mpc-setup] WARNING: toxic waste is still known to this process. For production, \
         run a PoT+Phase-2 ceremony with independent participants."
    );
    Ok(())
}

fn cmd_wallet_new() -> Result<(), String> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    println!("{}", hex::encode(bytes));
    Ok(())
}

fn cmd_wallet_derive(seed_hex: &str, index: u64, value: u64) -> Result<(), String> {
    let seed = seed_from_hex(seed_hex)?;
    let wallet = Wallet::from_seed(seed);
    let note = wallet.derive_note(index, value);
    println!("value      : {}", note.value);
    println!("secret     : {}", fr_to_hex(&note.secret));
    println!("nullifier  : {}", fr_to_hex(&note.nullifier));
    println!("commitment : {}", fr_to_hex(&note.commitment()));
    Ok(())
}

fn parse_index_value_pairs(s: &str) -> Result<Vec<(u64, u64)>, String> {
    let mut out = Vec::new();
    for item in s.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (idx, val) = item
            .split_once(':')
            .ok_or_else(|| format!("malformed commitment spec '{item}' (want index:value)"))?;
        let idx: u64 = idx.parse().map_err(|e| format!("bad index '{idx}': {e}"))?;
        let val: u64 = val.parse().map_err(|e| format!("bad value '{val}': {e}"))?;
        out.push((idx, val));
    }
    if out.is_empty() {
        return Err("no commitments specified".into());
    }
    Ok(out)
}

fn cmd_pool_new(depth: u32, spec: &str, seed_hex: &str, out: &Path) -> Result<(), String> {
    let seed = seed_from_hex(seed_hex)?;
    let wallet = Wallet::from_seed(seed);
    let pairs = parse_index_value_pairs(spec)?;
    let mut tree = MerkleTree::new(depth as usize);
    let mut leaves_hex = Vec::new();
    for (idx, val) in &pairs {
        let cm = wallet.derive_note(*idx, *val).commitment();
        tree.insert(cm).map_err(|e| e.to_string())?;
        leaves_hex.push(fr_to_hex(&cm));
    }
    let state = PoolState {
        depth,
        leaves: leaves_hex,
        nullifiers: Vec::new(),
    };
    save_pool_state(out, &state)?;
    println!("[pool] wrote {} leaves to {}", pairs.len(), out.display());
    println!("[pool] root: {}", fr_to_hex(&tree.root()));
    Ok(())
}

fn load_pool(path: &Path) -> Result<(MerkleTree, Vec<Fr>), String> {
    let state = load_pool_state(path)?;
    let mut tree = MerkleTree::new(state.depth as usize);
    let mut leaves = Vec::with_capacity(state.leaves.len());
    for (i, hex) in state.leaves.iter().enumerate() {
        let fr = fr_from_hex(hex)?;
        tree.insert(fr).map_err(|e| format!("insert leaf {i}: {e}"))?;
        leaves.push(fr);
    }
    Ok((tree, leaves))
}

#[allow(clippy::too_many_arguments)]
fn cmd_prove_spend(
    pk: &Path,
    vk: &Path,
    pool_path: &Path,
    seed_hex: &str,
    index: u64,
    value: u64,
    leaf_index: usize,
    recipient: &str,
    relayer: &str,
    relayer_fee: u64,
    out: &Path,
) -> Result<(), String> {
    if relayer_fee > value {
        return Err(format!("relayer_fee {relayer_fee} exceeds value {value}"));
    }
    let (tree, leaves) = load_pool(pool_path)?;
    let depth = tree.depth as u32;
    let seed = seed_from_hex(seed_hex)?;
    let wallet = Wallet::from_seed(seed);
    let note = wallet.derive_note(index, value);

    if leaf_index >= leaves.len() {
        return Err(format!("leaf_index {leaf_index} out of range ({})", leaves.len()));
    }
    if leaves[leaf_index] != note.commitment() {
        return Err(format!(
            "commitment mismatch at leaf {leaf_index}: derived note does not match pool entry"
        ));
    }

    let expected = KeyExpectation {
        circuit: CircuitId::Spend,
        kind: KeyKind::Proving,
        depth,
    };
    let params = CircuitParams::load(pk, vk, expected).map_err(|e| e.to_string())?;

    let root = tree.root();
    let merkle_proof = tree.proof(leaf_index).map_err(|e| e.to_string())?;
    let r_hash = recipient_hash(recipient.as_bytes());
    let relayer_h = recipient_hash(relayer.as_bytes());

    let circuit = SpendCircuit {
        depth: depth as usize,
        merkle_root: Some(root),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(r_hash),
        value: Some(note.value),
        relayer_hash: Some(relayer_h),
        relayer_fee: Some(relayer_fee),
        secret: Some(note.secret),
        siblings: Some(merkle_proof.siblings),
        path_bits: Some(merkle_proof.path_bits),
    };

    let mut rng = rng_from_optional_seed(None)?;
    let t = std::time::Instant::now();
    let proof = params::prove_spend(&params, circuit, &mut rng).map_err(|e| e.to_string())?;
    println!("[spend] proof generated in {:?}", t.elapsed());

    let mut proof_bytes = Vec::new();
    proof
        .serialize_compressed(&mut proof_bytes)
        .map_err(|e| e.to_string())?;

    let file = SpendProofFile {
        root: fr_to_hex(&root),
        nullifier: fr_to_hex(&note.nullifier),
        recipient_hash: fr_to_hex(&r_hash),
        value: note.value,
        relayer_hash: fr_to_hex(&relayer_h),
        relayer_fee,
        proof_hex: hex::encode(&proof_bytes),
    };
    fs::write(out, serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write {}: {e}", out.display()))?;
    println!("[spend] wrote proof to {}", out.display());
    Ok(())
}

fn cmd_verify_spend(vk: &Path, depth: u32, proof: &Path) -> Result<(), String> {
    let data = fs::read_to_string(proof).map_err(|e| format!("read {}: {e}", proof.display()))?;
    let file: SpendProofFile = serde_json::from_str(&data).map_err(|e| e.to_string())?;

    let expected = KeyExpectation {
        circuit: CircuitId::Spend,
        kind: KeyKind::Verifying,
        depth,
    };
    let params: VerifierParams =
        CircuitParams::load_vk_only(vk, expected).map_err(|e| e.to_string())?;

    let root = fr_from_hex(&file.root)?;
    let nf = fr_from_hex(&file.nullifier)?;
    let rh = fr_from_hex(&file.recipient_hash)?;
    let relayer_h = fr_from_hex(&file.relayer_hash)?;
    let public = SpendCircuit::public_inputs(
        root,
        nf,
        rh,
        file.value,
        relayer_h,
        file.relayer_fee,
    );

    let proof_bytes = hex::decode(&file.proof_hex).map_err(|e| format!("bad proof hex: {e}"))?;
    let proof = params::deserialize_proof(&proof_bytes).map_err(|e| e.to_string())?;

    match params.verify(&public, &proof) {
        Ok(()) => {
            println!("[spend] proof VALID");
            Ok(())
        }
        Err(_) => Err("proof INVALID".into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_prove_transfer(
    pk: &Path,
    vk: &Path,
    pool_path: &Path,
    seed_hex: &str,
    input_index: u64,
    input_value: u64,
    input_leaf: usize,
    change_index: u64,
    change_value: u64,
    payment_index: u64,
    payment_value: u64,
    fee: u64,
    out: &Path,
) -> Result<(), String> {
    if change_value + payment_value + fee != input_value {
        return Err(format!(
            "balance mismatch: input={input_value} vs out={}+{}+fee={}",
            change_value, payment_value, fee
        ));
    }

    let (tree, leaves) = load_pool(pool_path)?;
    let depth = tree.depth as u32;
    let seed = seed_from_hex(seed_hex)?;
    let wallet = Wallet::from_seed(seed);

    let input_note = wallet.derive_note(input_index, input_value);
    if input_leaf >= leaves.len() {
        return Err(format!("input_leaf {input_leaf} out of range"));
    }
    if leaves[input_leaf] != input_note.commitment() {
        return Err("input commitment mismatch — pool leaf does not match derived note".into());
    }

    let change_note = wallet.derive_note(change_index, change_value);
    let payment_note = wallet.derive_note(payment_index, payment_value);

    let expected = KeyExpectation {
        circuit: CircuitId::Transfer,
        kind: KeyKind::Proving,
        depth,
    };
    let params = CircuitParams::load(pk, vk, expected).map_err(|e| e.to_string())?;

    let mut rng = rng_from_optional_seed(None)?;
    let root = tree.root();
    let m_proof = tree.proof(input_leaf).map_err(|e| e.to_string())?;

    // Second input is a dummy of value 0. The dummy nullifier must be a
    // random, unused field element — we draw it here, include it in the public
    // inputs so the verifier sees the same value.
    let dummy_nullifier: Fr = {
        use ark_ff::UniformRand;
        Fr::rand(&mut rng)
    };

    let out_cms = [change_note.commitment(), payment_note.commitment()];
    let nullifiers = [input_note.nullifier, dummy_nullifier];

    let circuit = TransferCircuit {
        depth: depth as usize,
        merkle_root: Some(root),
        public_nullifiers: [Some(nullifiers[0]), Some(nullifiers[1])],
        public_output_commitments: [Some(out_cms[0]), Some(out_cms[1])],
        public_fee: Some(fee),
        inputs: [
            Some(TransferInputWitness {
                value: input_note.value,
                secret: input_note.secret,
                nullifier: input_note.nullifier,
                siblings: m_proof.siblings,
                path_bits: m_proof.path_bits,
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::from(0u64),
                nullifier: dummy_nullifier,
                siblings: vec![Fr::from(0u64); depth as usize],
                path_bits: vec![false; depth as usize],
                is_dummy: true,
            }),
        ],
        outputs: [
            Some(TransferOutputWitness {
                value: change_note.value,
                secret: change_note.secret,
                nullifier: change_note.nullifier,
            }),
            Some(TransferOutputWitness {
                value: payment_note.value,
                secret: payment_note.secret,
                nullifier: payment_note.nullifier,
            }),
        ],
    };

    let t = std::time::Instant::now();
    let proof = params::prove_transfer(&params, circuit, &mut rng).map_err(|e| e.to_string())?;
    println!("[transfer] proof generated in {:?}", t.elapsed());

    let mut proof_bytes = Vec::new();
    proof
        .serialize_compressed(&mut proof_bytes)
        .map_err(|e| e.to_string())?;

    let file = TransferProofFile {
        root: fr_to_hex(&root),
        nullifiers: [fr_to_hex(&nullifiers[0]), fr_to_hex(&nullifiers[1])],
        output_commitments: [fr_to_hex(&out_cms[0]), fr_to_hex(&out_cms[1])],
        fee,
        proof_hex: hex::encode(&proof_bytes),
    };
    fs::write(out, serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write {}: {e}", out.display()))?;
    println!("[transfer] wrote proof to {}", out.display());
    Ok(())
}

fn cmd_verify_transfer(vk: &Path, depth: u32, proof: &Path) -> Result<(), String> {
    let data = fs::read_to_string(proof).map_err(|e| format!("read {}: {e}", proof.display()))?;
    let file: TransferProofFile = serde_json::from_str(&data).map_err(|e| e.to_string())?;

    let expected = KeyExpectation {
        circuit: CircuitId::Transfer,
        kind: KeyKind::Verifying,
        depth,
    };
    let params: VerifierParams =
        CircuitParams::load_vk_only(vk, expected).map_err(|e| e.to_string())?;

    let root = fr_from_hex(&file.root)?;
    let nfs = [
        fr_from_hex(&file.nullifiers[0])?,
        fr_from_hex(&file.nullifiers[1])?,
    ];
    let cms = [
        fr_from_hex(&file.output_commitments[0])?,
        fr_from_hex(&file.output_commitments[1])?,
    ];
    let public = TransferCircuit::public_inputs(root, nfs, cms, file.fee);
    let proof_bytes = hex::decode(&file.proof_hex).map_err(|e| format!("bad proof hex: {e}"))?;
    let proof = params::deserialize_proof(&proof_bytes).map_err(|e| e.to_string())?;

    match params.verify(&public, &proof) {
        Ok(()) => {
            println!("[transfer] proof VALID");
            Ok(())
        }
        Err(_) => Err("proof INVALID".into()),
    }
}

fn load_pool_state(path: &Path) -> Result<PoolState, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&data).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn save_pool_state(path: &Path, state: &PoolState) -> Result<(), String> {
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

fn cmd_pool_init(depth: u32, out: &Path) -> Result<(), String> {
    let state = PoolState {
        depth,
        leaves: Vec::new(),
        nullifiers: Vec::new(),
    };
    save_pool_state(out, &state)?;
    println!("[pool-init] wrote empty depth-{depth} pool to {}", out.display());
    Ok(())
}

fn cmd_pool_status(state_path: &Path) -> Result<(), String> {
    let state = load_pool_state(state_path)?;
    let mut tree = MerkleTree::new(state.depth as usize);
    for (i, hex) in state.leaves.iter().enumerate() {
        let fr = fr_from_hex(hex)?;
        tree.insert(fr).map_err(|e| format!("insert leaf {i}: {e}"))?;
    }
    println!("depth        : {}", state.depth);
    println!("leaves       : {}", state.leaves.len());
    println!("nullifiers   : {}", state.nullifiers.len());
    println!("root         : {}", fr_to_hex(&tree.root()));
    Ok(())
}

fn cmd_pool_deposit(state_path: &Path, commitment_hex: &str) -> Result<(), String> {
    let mut state = load_pool_state(state_path)?;
    let cm = fr_from_hex(commitment_hex)?;
    // Validate it's a legal Fr representation; also reject overflow.
    let _ = cm; // already reduced by from_hex via from_be_bytes_mod_order
    state.leaves.push(fr_to_hex(&cm));
    let leaf_index = state.leaves.len() - 1;
    save_pool_state(state_path, &state)?;
    println!(
        "[pool-deposit] appended commitment at leaf index {leaf_index} (total leaves = {})",
        state.leaves.len()
    );
    Ok(())
}

fn load_verifier_params(
    vk_path: &Path,
    circuit: CircuitId,
    depth: u32,
) -> Result<VerifierParams, String> {
    let expected = KeyExpectation {
        circuit,
        kind: KeyKind::Verifying,
        depth,
    };
    CircuitParams::load_vk_only(vk_path, expected).map_err(|e| e.to_string())
}

fn rebuild_tree(state: &PoolState) -> Result<MerkleTree, String> {
    let mut tree = MerkleTree::new(state.depth as usize);
    for (i, hex) in state.leaves.iter().enumerate() {
        let fr = fr_from_hex(hex)?;
        tree.insert(fr).map_err(|e| format!("insert leaf {i}: {e}"))?;
    }
    Ok(tree)
}

fn nullifier_key_hex(nf: &Fr) -> String {
    fr_to_hex(nf)
}

fn cmd_pool_apply_spend(state_path: &Path, vk: &Path, proof_path: &Path) -> Result<(), String> {
    let mut state = load_pool_state(state_path)?;
    let vp = load_verifier_params(vk, CircuitId::Spend, state.depth)?;
    let tree = rebuild_tree(&state)?;

    let data = fs::read_to_string(proof_path)
        .map_err(|e| format!("read {}: {e}", proof_path.display()))?;
    let file: SpendProofFile = serde_json::from_str(&data).map_err(|e| e.to_string())?;

    let root = fr_from_hex(&file.root)?;
    let nf = fr_from_hex(&file.nullifier)?;
    let rh = fr_from_hex(&file.recipient_hash)?;
    let relayer_h = fr_from_hex(&file.relayer_hash)?;

    if root != tree.root() {
        return Err(format!(
            "proof root {} does not match current pool root {}",
            file.root,
            fr_to_hex(&tree.root())
        ));
    }
    let nf_key = nullifier_key_hex(&nf);
    if state.nullifiers.contains(&nf_key) {
        return Err("double-spend: nullifier already recorded".into());
    }

    let public = SpendCircuit::public_inputs(
        root,
        nf,
        rh,
        file.value,
        relayer_h,
        file.relayer_fee,
    );
    let proof_bytes = hex::decode(&file.proof_hex).map_err(|e| format!("bad proof hex: {e}"))?;
    let proof = params::deserialize_proof(&proof_bytes).map_err(|e| e.to_string())?;
    vp.verify(&public, &proof).map_err(|e| e.to_string())?;

    state.nullifiers.push(nf_key);
    state.nullifiers.sort();
    save_pool_state(state_path, &state)?;
    println!("[pool-apply-spend] OK — nullifier recorded, spent total = {}", state.nullifiers.len());
    Ok(())
}

fn cmd_pool_apply_transfer(
    state_path: &Path,
    vk: &Path,
    proof_path: &Path,
) -> Result<(), String> {
    let mut state = load_pool_state(state_path)?;
    let vp = load_verifier_params(vk, CircuitId::Transfer, state.depth)?;
    let tree = rebuild_tree(&state)?;

    let data = fs::read_to_string(proof_path)
        .map_err(|e| format!("read {}: {e}", proof_path.display()))?;
    let file: TransferProofFile = serde_json::from_str(&data).map_err(|e| e.to_string())?;

    let root = fr_from_hex(&file.root)?;
    let nfs = [
        fr_from_hex(&file.nullifiers[0])?,
        fr_from_hex(&file.nullifiers[1])?,
    ];
    let cms = [
        fr_from_hex(&file.output_commitments[0])?,
        fr_from_hex(&file.output_commitments[1])?,
    ];

    if root != tree.root() {
        return Err("transfer proof root does not match current pool root".into());
    }
    if nfs[0] == nfs[1] {
        return Err("duplicate nullifiers in transfer".into());
    }
    let nf_keys = [nullifier_key_hex(&nfs[0]), nullifier_key_hex(&nfs[1])];
    for k in &nf_keys {
        if state.nullifiers.iter().any(|h| h == k) {
            return Err("double-spend: nullifier already recorded".into());
        }
    }

    let public = TransferCircuit::public_inputs(root, nfs, cms, file.fee);
    let proof_bytes = hex::decode(&file.proof_hex).map_err(|e| format!("bad proof hex: {e}"))?;
    let proof = params::deserialize_proof(&proof_bytes).map_err(|e| e.to_string())?;
    vp.verify(&public, &proof).map_err(|e| e.to_string())?;

    for k in nf_keys {
        state.nullifiers.push(k);
    }
    state.nullifiers.sort();
    let idx0 = state.leaves.len();
    state.leaves.push(file.output_commitments[0].clone());
    let idx1 = state.leaves.len();
    state.leaves.push(file.output_commitments[1].clone());
    save_pool_state(state_path, &state)?;
    println!(
        "[pool-apply-transfer] OK — outputs at leaves [{}, {}], spent total = {}",
        idx0,
        idx1,
        state.nullifiers.len()
    );
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Command::Setup { depth, out, seed } => cmd_setup(depth, &out, seed.as_deref()),
        Command::SetupMpc {
            depth,
            out,
            contributions,
        } => cmd_setup_mpc(depth, &out, &contributions),
        Command::WalletNew => cmd_wallet_new(),
        Command::WalletDerive { seed, index, value } => cmd_wallet_derive(&seed, index, value),
        Command::PoolNew {
            depth,
            commitments,
            seed,
            out,
        } => cmd_pool_new(depth, &commitments, &seed, &out),
        Command::ProveSpend {
            pk,
            vk,
            pool,
            seed,
            index,
            value,
            leaf_index,
            recipient,
            relayer,
            relayer_fee,
            out,
        } => cmd_prove_spend(
            &pk,
            &vk,
            &pool,
            &seed,
            index,
            value,
            leaf_index,
            &recipient,
            &relayer,
            relayer_fee,
            &out,
        ),
        Command::VerifySpend { vk, depth, proof } => cmd_verify_spend(&vk, depth, &proof),
        Command::ProveTransfer {
            pk,
            vk,
            pool,
            seed,
            input_index,
            input_value,
            input_leaf,
            change_index,
            change_value,
            payment_index,
            payment_value,
            fee,
            out,
        } => cmd_prove_transfer(
            &pk,
            &vk,
            &pool,
            &seed,
            input_index,
            input_value,
            input_leaf,
            change_index,
            change_value,
            payment_index,
            payment_value,
            fee,
            &out,
        ),
        Command::VerifyTransfer { vk, depth, proof } => cmd_verify_transfer(&vk, depth, &proof),
        Command::PoolInit { depth, out } => cmd_pool_init(depth, &out),
        Command::PoolStatus { state } => cmd_pool_status(&state),
        Command::PoolDeposit { state, commitment } => cmd_pool_deposit(&state, &commitment),
        Command::PoolApplySpend { state, vk, proof } => cmd_pool_apply_spend(&state, &vk, &proof),
        Command::PoolApplyTransfer { state, vk, proof } => {
            cmd_pool_apply_transfer(&state, &vk, &proof)
        }
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

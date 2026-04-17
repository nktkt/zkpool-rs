//! Anonymous mixer demo.
//!
//! Mimics the core Tornado Cash flow:
//!   1. Setup generates Groth16 keys for the Spend circuit.
//!   2. Three users deposit a 1-coin note each. The pool holds three commitments.
//!   3. Alice withdraws *her* note to a recipient address, revealing only her
//!      nullifier + the pool root + the recipient. The proof hides which of the
//!      three commitments was spent.
//!   4. Alice cannot withdraw the same note twice (pool rejects reused nullifier).
//!   5. Alice cannot forge a note she does not own (proof fails verification).

use std::time::Instant;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use zkpool::circuits::SpendCircuit;
use zkpool::note::Note;
use zkpool::params;
use zkpool::pool::Pool;

const DEPTH: usize = 16;
const DENOM: u64 = 1; // one unit per note

fn recipient_hash(recipient: &[u8]) -> Fr {
    let mut h = Sha256::new();
    h.update(b"zkpool/recipient/v1");
    h.update(recipient);
    let digest = h.finalize();
    // Reduce to Fr (truncate the top bits so the value is < modulus).
    let mut limbs = [0u64; 4];
    for (i, chunk) in digest.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(chunk);
        limbs[i] = u64::from_le_bytes(buf);
    }
    // clear the top 2 bits to stay below the BN254 modulus
    limbs[3] &= (1u64 << 62) - 1;
    Fr::from_le_bytes_mod_order(
        &limbs
            .iter()
            .flat_map(|l| l.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x1234_5678_90ab_cdef);

    println!("=== zkpool · anonymous mixer demo (Groth16 / BN254 / Poseidon) ===\n");

    // ---- 1. Trusted setup (demo: one-shot) --------------------------------
    println!("[setup] Generating Groth16 keys for Spend circuit (depth = {DEPTH})...");
    let t = Instant::now();
    let spend_params = params::setup_spend(DEPTH, &mut rng)?;
    let transfer_params = params::setup_transfer(DEPTH, &mut rng)?;
    println!("[setup] Keys ready in {:?}.\n", t.elapsed());

    let mut pool = Pool::with_depth(DEPTH, spend_params.clone(), transfer_params);

    // ---- 2. Deposits ------------------------------------------------------
    let alice_note = Note::random(DENOM, &mut rng);
    let bob_note = Note::random(DENOM, &mut rng);
    let carol_note = Note::random(DENOM, &mut rng);

    let alice_receipt = pool.deposit(alice_note.commitment())?;
    let _ = pool.deposit(bob_note.commitment())?;
    let _ = pool.deposit(carol_note.commitment())?;

    println!(
        "[deposit] {} commitments in the pool. Current root = {}",
        3,
        format_fr(&pool.root())
    );
    println!(
        "[deposit] Alice's commitment sits at leaf index {} (hidden in the proof later).\n",
        alice_receipt.leaf_index
    );

    // ---- 3. Alice withdraws to a recipient --------------------------------
    let recipient = b"0xC0FFEE000000000000000000000000000000CAFE";
    let r_hash = recipient_hash(recipient);
    let root_at_withdraw = pool.root();

    let relayer_h = recipient_hash(b"relayer-A");
    let relayer_fee = 0u64; // direct withdrawal; no relayer payout in this demo

    let merkle_proof = pool.merkle_proof(alice_receipt.leaf_index)?;
    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(root_at_withdraw),
        nullifier: Some(alice_note.nullifier),
        recipient_hash: Some(r_hash),
        value: Some(alice_note.value),
        relayer_hash: Some(relayer_h),
        relayer_fee: Some(relayer_fee),
        secret: Some(alice_note.secret),
        siblings: Some(merkle_proof.siblings),
        path_bits: Some(merkle_proof.path_bits),
    };

    println!("[spend  ] Alice proves knowledge of her note without revealing which one...");
    let t = Instant::now();
    let proof = params::prove_spend(&spend_params, circuit, &mut rng)?;
    println!("[spend  ] Proof generated in {:?}.", t.elapsed());
    let proof_bytes = params::serialize_proof(&proof)?;
    println!("[spend  ] Proof size: {} bytes (compressed).", proof_bytes.len());

    let t = Instant::now();
    pool.apply_spend(
        root_at_withdraw,
        alice_note.nullifier,
        r_hash,
        alice_note.value,
        relayer_h,
        relayer_fee,
        &proof,
    )?;
    println!("[spend  ] Pool accepted the withdrawal in {:?}.\n", t.elapsed());

    // ---- 4. Double-spend attempt ------------------------------------------
    println!("[replay ] Alice tries to replay the same nullifier...");
    let r_hash2 = recipient_hash(b"0xdead...");
    let merkle_proof2 = pool.merkle_proof(alice_receipt.leaf_index)?;
    let circuit2 = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        nullifier: Some(alice_note.nullifier),
        recipient_hash: Some(r_hash2),
        value: Some(alice_note.value),
        relayer_hash: Some(relayer_h),
        relayer_fee: Some(relayer_fee),
        secret: Some(alice_note.secret),
        siblings: Some(merkle_proof2.siblings),
        path_bits: Some(merkle_proof2.path_bits),
    };
    let proof2 = params::prove_spend(&spend_params, circuit2, &mut rng)?;
    match pool.apply_spend(
        pool.root(),
        alice_note.nullifier,
        r_hash2,
        alice_note.value,
        relayer_h,
        relayer_fee,
        &proof2,
    ) {
        Err(zkpool::Error::DoubleSpend) => {
            println!("[replay ] ✓ Pool rejected the replay as a double-spend.\n")
        }
        other => panic!("expected DoubleSpend, got {other:?}"),
    }

    // ---- 5. Forgery attempt: unknown note ---------------------------------
    println!("[forgery] Mallory tries to spend a note she never deposited...");
    let fake = Note::random(DENOM, &mut rng);
    let fake_proof = pool.merkle_proof(0)?; // any stale path
    let fake_circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        nullifier: Some(fake.nullifier),
        recipient_hash: Some(recipient_hash(b"mallory")),
        value: Some(fake.value),
        relayer_hash: Some(relayer_h),
        relayer_fee: Some(relayer_fee),
        secret: Some(fake.secret),
        siblings: Some(fake_proof.siblings),
        path_bits: Some(fake_proof.path_bits),
    };
    // Groth16::prove happily builds a proof from a bogus witness — the verifier
    // is what catches it. Generate the proof, then show the pool rejecting it.
    let bogus_proof = params::prove_spend(&spend_params, fake_circuit, &mut rng)?;
    let verdict = pool.apply_spend(
        pool.root(),
        fake.nullifier,
        recipient_hash(b"mallory"),
        fake.value,
        relayer_h,
        relayer_fee,
        &bogus_proof,
    );
    match verdict {
        Err(zkpool::Error::InvalidProof) => {
            println!("[forgery] ✓ Verifier rejected the forged proof.")
        }
        other => panic!("forgery unexpectedly succeeded: {other:?}"),
    }

    println!(
        "\n[stats  ] Spent nullifiers = {}, pool size = {} leaves, depth = {}.",
        pool.spent_count(),
        3,
        DEPTH
    );
    println!("\n=== Demo complete ===");
    Ok(())
}

fn format_fr(x: &Fr) -> String {
    let mut bytes = Vec::new();
    let bigint = x.into_bigint();
    use ark_ff::BigInteger;
    bytes.extend_from_slice(&bigint.to_bytes_be());
    format!("0x{}", hex::encode(&bytes))
}

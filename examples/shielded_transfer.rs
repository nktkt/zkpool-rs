//! Shielded transfer demo.
//!
//! Flow:
//!   1. Setup Groth16 keys for Spend + Transfer circuits.
//!   2. Alice deposits a note worth 1000 units.
//!   3. Alice executes a shielded transfer consuming her note and creating
//!      two new notes: a 300-unit payment to Bob + a 690-unit change back to
//!      Alice, with a 10-unit fee to a relayer.
//!      The ON-CHAIN observer sees: the root, the two nullifiers (one real,
//!      one dummy), the two new commitments, and the fee.
//!      They do NOT learn the amounts of the input or the outputs.
//!   4. Bob later withdraws his 300-unit note via the Spend circuit.
//!   5. We also show that inflating the outputs (try to print money) fails.

use std::time::Instant;

use ark_bn254::Fr;
use ark_ff::{PrimeField, UniformRand, Zero};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use zkpool::circuits::{SpendCircuit, TransferCircuit, TransferInputWitness, TransferOutputWitness};
use zkpool::note::Note;
use zkpool::params;
use zkpool::pool::Pool;

const DEPTH: usize = 16;

fn recipient_hash(recipient: &[u8]) -> Fr {
    let mut h = Sha256::new();
    h.update(b"zkpool/recipient/v1");
    h.update(recipient);
    let digest = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    bytes[31] &= 0x3f; // clear top 2 bits → below BN254 modulus
    Fr::from_le_bytes_mod_order(&bytes)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = ChaCha20Rng::seed_from_u64(0xfeed_face_dead_c0de);

    println!("=== zkpool · shielded transfer demo ===\n");

    // ---- Setup -----------------------------------------------------------
    println!("[setup   ] Generating Groth16 keys (spend + transfer), depth = {DEPTH}...");
    let t = Instant::now();
    let spend_params = params::setup_spend(DEPTH, &mut rng)?;
    let transfer_params = params::setup_transfer(DEPTH, &mut rng)?;
    println!("[setup   ] Keys ready in {:?}.\n", t.elapsed());

    let mut pool = Pool::with_depth(DEPTH, spend_params.clone(), transfer_params.clone());

    // Seed the anonymity set with unrelated notes so Alice's transfer hides inside them.
    for _ in 0..4 {
        let decoy = Note::random(500, &mut rng);
        pool.deposit(decoy.commitment())?;
    }

    // ---- Alice deposits --------------------------------------------------
    let alice_note = Note::random(1_000, &mut rng);
    let alice_receipt = pool.deposit(alice_note.commitment())?;
    println!(
        "[deposit ] Alice deposited a 1000-unit note at leaf {}. Pool now has {} leaves.",
        alice_receipt.leaf_index,
        pool.tree.len()
    );
    println!("[deposit ] Root = {}\n", format_fr(&pool.root()));

    // ---- Shielded transfer: Alice (1000) → Bob (300) + change (690) + fee 10 ----
    let change_note = Note::new(690, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let bob_note = Note::new(300, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let fee: u64 = 10;

    let dummy_nullifier = Fr::rand(&mut rng); // dummy input picks an arbitrary fresh nullifier

    let out_cms = [change_note.commitment(), bob_note.commitment()];
    let public_nfs = [alice_note.nullifier, dummy_nullifier];

    let merkle_proof = pool.merkle_proof(alice_receipt.leaf_index)?;
    let root_at_transfer = pool.root();

    let transfer_circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(root_at_transfer),
        public_nullifiers: [Some(public_nfs[0]), Some(public_nfs[1])],
        public_output_commitments: [Some(out_cms[0]), Some(out_cms[1])],
        public_fee: Some(fee),
        inputs: [
            Some(TransferInputWitness {
                value: alice_note.value,
                secret: alice_note.secret,
                nullifier: alice_note.nullifier,
                siblings: merkle_proof.siblings.clone(),
                path_bits: merkle_proof.path_bits.clone(),
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: dummy_nullifier,
                siblings: vec![Fr::zero(); DEPTH],
                path_bits: vec![false; DEPTH],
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
                value: bob_note.value,
                secret: bob_note.secret,
                nullifier: bob_note.nullifier,
            }),
        ],
    };

    println!(
        "[transfer] Alice is sending 300 to Bob, keeping 690 as change, paying {fee} fee..."
    );
    let t = Instant::now();
    let transfer_proof = params::prove_transfer(&transfer_params, transfer_circuit, &mut rng)?;
    println!("[transfer] Proof generated in {:?}.", t.elapsed());

    let t = Instant::now();
    let out_indices = pool.apply_transfer(
        root_at_transfer,
        public_nfs,
        out_cms,
        fee,
        &transfer_proof,
    )?;
    println!(
        "[transfer] Pool accepted. New change leaf = {}, Bob leaf = {}. Verify took {:?}.",
        out_indices[0],
        out_indices[1],
        t.elapsed()
    );
    println!(
        "[transfer] Root after transfer = {}\n",
        format_fr(&pool.root())
    );

    // ---- Bob withdraws his 300 ------------------------------------------
    let bob_leaf_index = out_indices[1];
    let bob_proof = pool.merkle_proof(bob_leaf_index)?;
    let bob_recipient = recipient_hash(b"bob@example");
    let bob_relayer = recipient_hash(b"bob-direct");
    let bob_relayer_fee = 0u64;
    let bob_withdraw_circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        nullifier: Some(bob_note.nullifier),
        recipient_hash: Some(bob_recipient),
        value: Some(bob_note.value),
        relayer_hash: Some(bob_relayer),
        relayer_fee: Some(bob_relayer_fee),
        secret: Some(bob_note.secret),
        siblings: Some(bob_proof.siblings),
        path_bits: Some(bob_proof.path_bits),
    };
    let t = Instant::now();
    let bob_proof = params::prove_spend(&spend_params, bob_withdraw_circuit, &mut rng)?;
    println!(
        "[withdraw] Bob withdraws his 300-unit note. Proof in {:?}.",
        t.elapsed()
    );
    pool.apply_spend(
        pool.root(),
        bob_note.nullifier,
        bob_recipient,
        bob_note.value,
        bob_relayer,
        bob_relayer_fee,
        &bob_proof,
    )?;
    println!("[withdraw] ✓ Bob's 300 received.\n");

    // ---- Attack: inflate outputs (create value) --------------------------
    println!("[attack  ] Eve tries to inflate a transfer output (break conservation)...");
    let eve_note = Note::random(100, &mut rng);
    let eve_receipt = pool.deposit(eve_note.commitment())?;

    let inflated_change = Note::new(1_000_000, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let inflated_bob = Note::new(0, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let eve_merkle = pool.merkle_proof(eve_receipt.leaf_index)?;

    let eve_dummy_nf = Fr::rand(&mut rng);
    let eve_nfs = [eve_note.nullifier, eve_dummy_nf];
    let eve_cms = [inflated_change.commitment(), inflated_bob.commitment()];

    let bogus_circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        public_nullifiers: [Some(eve_nfs[0]), Some(eve_nfs[1])],
        public_output_commitments: [Some(eve_cms[0]), Some(eve_cms[1])],
        public_fee: Some(0),
        inputs: [
            Some(TransferInputWitness {
                value: eve_note.value,
                secret: eve_note.secret,
                nullifier: eve_note.nullifier,
                siblings: eve_merkle.siblings,
                path_bits: eve_merkle.path_bits,
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: eve_dummy_nf,
                siblings: vec![Fr::zero(); DEPTH],
                path_bits: vec![false; DEPTH],
                is_dummy: true,
            }),
        ],
        outputs: [
            Some(TransferOutputWitness {
                value: inflated_change.value,
                secret: inflated_change.secret,
                nullifier: inflated_change.nullifier,
            }),
            Some(TransferOutputWitness {
                value: inflated_bob.value,
                secret: inflated_bob.secret,
                nullifier: inflated_bob.nullifier,
            }),
        ],
    };
    let bogus_proof = params::prove_transfer(&transfer_params, bogus_circuit, &mut rng)?;
    let verdict = pool.apply_transfer(pool.root(), eve_nfs, eve_cms, 0, &bogus_proof);
    match verdict {
        Err(zkpool::Error::InvalidProof) => {
            println!("[attack  ] ✓ Verifier rejected the bogus transfer (balance constraint violated).")
        }
        other => panic!("attack unexpectedly succeeded: {other:?}"),
    }

    println!("\n[stats   ] Pool leaves = {}, spent nullifiers = {}.", pool.tree.len(), pool.spent_count());
    println!("\n=== Demo complete ===");
    Ok(())
}

fn format_fr(x: &Fr) -> String {
    use ark_ff::BigInteger;
    let bigint = x.into_bigint();
    format!("0x{}", hex::encode(bigint.to_bytes_be()))
}

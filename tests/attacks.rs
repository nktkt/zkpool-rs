//! Adversarial scenarios: every test here constructs a specific attack and
//! asserts the pool / verifier rejects it. These exist to catch regressions
//! in circuit constraints and pool invariants.

use ark_bn254::Fr;
use ark_ff::{UniformRand, Zero};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use zkpool::circuits::{SpendCircuit, TransferCircuit, TransferInputWitness, TransferOutputWitness};
use zkpool::note::Note;
use zkpool::params::{self, CircuitParams};
use zkpool::pool::Pool;

const DEPTH: usize = 8;

struct Ctx {
    pool: Pool,
    spend: CircuitParams,
    transfer: CircuitParams,
    rng: ChaCha20Rng,
}

fn setup() -> Ctx {
    let mut rng = ChaCha20Rng::seed_from_u64(0xa77ac45);
    let spend = params::setup_spend(DEPTH, &mut rng).unwrap();
    let transfer = params::setup_transfer(DEPTH, &mut rng).unwrap();
    let pool = Pool::with_depth(DEPTH, spend.clone(), transfer.clone());
    Ctx { pool, spend, transfer, rng }
}

#[test]
fn spend_rejects_stale_root() {
    let mut ctx = setup();
    let note = Note::random(42, &mut ctx.rng);
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let stale_root = ctx.pool.root();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    // Another deposit advances the root — the stale root is no longer current.
    ctx.pool.deposit(Note::random(1, &mut ctx.rng).commitment()).unwrap();
    assert_ne!(stale_root, ctx.pool.root());

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(stale_root),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(Fr::from(1u64)),
        value: Some(note.value),
        relayer_hash: Some(Fr::from(2u64)),
        relayer_fee: Some(0),
        secret: Some(note.secret),
        siblings: Some(merkle.siblings),
        path_bits: Some(merkle.path_bits),
    };
    let proof = params::prove_spend(&ctx.spend, circuit, &mut ctx.rng).unwrap();
    let verdict = ctx.pool.apply_spend(
        stale_root,
        note.nullifier,
        Fr::from(1u64),
        note.value,
        Fr::from(2u64),
        0,
        &proof,
    );
    assert!(matches!(verdict, Err(zkpool::Error::Protocol(_))));
}

#[test]
fn spend_rejects_wrong_value_in_public_input() {
    let mut ctx = setup();
    let note = Note::random(500, &mut ctx.rng);
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(Fr::from(1u64)),
        value: Some(note.value),
        relayer_hash: Some(Fr::from(2u64)),
        relayer_fee: Some(0),
        secret: Some(note.secret),
        siblings: Some(merkle.siblings),
        path_bits: Some(merkle.path_bits),
    };
    let proof = params::prove_spend(&ctx.spend, circuit, &mut ctx.rng).unwrap();

    let verdict = ctx.pool.apply_spend(
        ctx.pool.root(),
        note.nullifier,
        Fr::from(1u64),
        note.value.wrapping_add(1),
        Fr::from(2u64),
        0,
        &proof,
    );
    assert!(matches!(verdict, Err(zkpool::Error::InvalidProof)));
}

#[test]
fn spend_rejects_fee_greater_than_value() {
    let mut ctx = setup();
    let note = Note::random(10, &mut ctx.rng);
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(Fr::from(1u64)),
        value: Some(note.value),
        relayer_hash: Some(Fr::from(2u64)),
        relayer_fee: Some(11),
        secret: Some(note.secret),
        siblings: Some(merkle.siblings),
        path_bits: Some(merkle.path_bits),
    };
    let build = params::prove_spend(&ctx.spend, circuit, &mut ctx.rng);
    match build {
        Err(_) => { /* unsatisfiable witness — good */ }
        Ok(proof) => {
            let verdict = ctx.pool.apply_spend(
                ctx.pool.root(),
                note.nullifier,
                Fr::from(1u64),
                note.value,
                Fr::from(2u64),
                11,
                &proof,
            );
            assert!(
                matches!(verdict, Err(zkpool::Error::InvalidProof)),
                "fee>value must be rejected by verifier when prove unexpectedly succeeded"
            );
        }
    }
}

#[test]
fn transfer_rejects_duplicate_nullifier_across_inputs() {
    let mut ctx = setup();
    let note = Note::new(1000, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    let change = Note::new(500, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let payment = Note::new(500, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));

    let nfs = [note.nullifier, note.nullifier];
    let cms = [change.commitment(), payment.commitment()];

    let circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(0),
        inputs: [
            Some(TransferInputWitness {
                value: note.value,
                secret: note.secret,
                nullifier: note.nullifier,
                siblings: merkle.siblings.clone(),
                path_bits: merkle.path_bits.clone(),
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: note.nullifier,
                siblings: vec![Fr::zero(); DEPTH],
                path_bits: vec![false; DEPTH],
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
    let proof = params::prove_transfer(&ctx.transfer, circuit, &mut ctx.rng).unwrap();
    let verdict = ctx.pool.apply_transfer(ctx.pool.root(), nfs, cms, 0, &proof);
    assert!(
        matches!(verdict, Err(zkpool::Error::Protocol(_))),
        "pool must reject identical nullifiers in one transfer, got {verdict:?}"
    );
}

#[test]
fn transfer_rejects_swapped_output_commitments() {
    let mut ctx = setup();
    let note = Note::new(800, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    let change = Note::new(300, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let payment = Note::new(500, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let dummy_nf = Fr::rand(&mut ctx.rng);
    let nfs = [note.nullifier, dummy_nf];
    let cms = [change.commitment(), payment.commitment()];

    let circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(0),
        inputs: [
            Some(TransferInputWitness {
                value: note.value,
                secret: note.secret,
                nullifier: note.nullifier,
                siblings: merkle.siblings,
                path_bits: merkle.path_bits,
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: dummy_nf,
                siblings: vec![Fr::zero(); DEPTH],
                path_bits: vec![false; DEPTH],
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
    let proof = params::prove_transfer(&ctx.transfer, circuit, &mut ctx.rng).unwrap();

    let swapped = [cms[1], cms[0]];
    let verdict = ctx.pool.apply_transfer(ctx.pool.root(), nfs, swapped, 0, &proof);
    assert!(
        matches!(verdict, Err(zkpool::Error::InvalidProof)),
        "swapped outputs must not verify, got {verdict:?}"
    );
}

#[test]
fn transfer_rejects_tampered_fee() {
    let mut ctx = setup();
    let note = Note::new(1000, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let receipt = ctx.pool.deposit(note.commitment()).unwrap();
    let merkle = ctx.pool.merkle_proof(receipt.leaf_index).unwrap();

    let change = Note::new(400, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let payment = Note::new(595, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let fee = 5u64;
    let dummy_nf = Fr::rand(&mut ctx.rng);
    let nfs = [note.nullifier, dummy_nf];
    let cms = [change.commitment(), payment.commitment()];

    let circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(fee),
        inputs: [
            Some(TransferInputWitness {
                value: note.value,
                secret: note.secret,
                nullifier: note.nullifier,
                siblings: merkle.siblings,
                path_bits: merkle.path_bits,
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: dummy_nf,
                siblings: vec![Fr::zero(); DEPTH],
                path_bits: vec![false; DEPTH],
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
    let proof = params::prove_transfer(&ctx.transfer, circuit, &mut ctx.rng).unwrap();

    let verdict = ctx.pool.apply_transfer(ctx.pool.root(), nfs, cms, 0, &proof);
    assert!(
        matches!(verdict, Err(zkpool::Error::InvalidProof)),
        "tampered fee must fail verification, got {verdict:?}"
    );
}

#[test]
fn truncated_proof_bytes_are_rejected() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xbad);
    let params = params::setup_membership(DEPTH, &mut rng).unwrap();
    let mut tree = zkpool::merkle::MerkleTree::new(DEPTH);
    for i in 1u64..=5 {
        tree.insert(Fr::from(i)).unwrap();
    }
    let leaf = Fr::from(3u64);
    let mp = tree.proof(2).unwrap();
    let circuit = zkpool::circuits::MembershipCircuit {
        depth: DEPTH,
        merkle_root: Some(tree.root()),
        leaf: Some(leaf),
        siblings: Some(mp.siblings),
        path_bits: Some(mp.path_bits),
    };
    let proof = params::prove_membership(&params, circuit, &mut rng).unwrap();
    let bytes = params::serialize_proof(&proof).unwrap();

    assert!(bytes.len() > 4);
    let truncated = &bytes[..bytes.len() - 4];
    assert!(params::deserialize_proof(truncated).is_err());

    let mut flipped = bytes.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    match params::deserialize_proof(&flipped) {
        Err(_) => { /* caught at decode */ }
        Ok(bad_proof) => {
            assert!(matches!(
                params::verify(&params, &[tree.root()], &bad_proof),
                Err(zkpool::Error::InvalidProof)
            ));
        }
    }
}

#[test]
fn pool_rejects_spend_of_unknown_leaf() {
    let mut ctx = setup();
    for _ in 0..3 {
        ctx.pool.deposit(Note::random(1, &mut ctx.rng).commitment()).unwrap();
    }

    let mut fake_tree = zkpool::merkle::MerkleTree::new(DEPTH);
    let ghost = Note::new(9999, Fr::rand(&mut ctx.rng), Fr::rand(&mut ctx.rng));
    let idx = fake_tree.insert(ghost.commitment()).unwrap();
    let fake_path = fake_tree.proof(idx).unwrap();
    assert_ne!(fake_tree.root(), ctx.pool.root());

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(ctx.pool.root()),
        nullifier: Some(ghost.nullifier),
        recipient_hash: Some(Fr::from(1u64)),
        value: Some(ghost.value),
        relayer_hash: Some(Fr::from(2u64)),
        relayer_fee: Some(0),
        secret: Some(ghost.secret),
        siblings: Some(fake_path.siblings),
        path_bits: Some(fake_path.path_bits),
    };
    let proof = params::prove_spend(&ctx.spend, circuit, &mut ctx.rng).unwrap();
    let verdict = ctx.pool.apply_spend(
        ctx.pool.root(),
        ghost.nullifier,
        Fr::from(1u64),
        ghost.value,
        Fr::from(2u64),
        0,
        &proof,
    );
    assert!(matches!(verdict, Err(zkpool::Error::InvalidProof)));
}

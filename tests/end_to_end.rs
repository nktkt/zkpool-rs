//! End-to-end integration tests exercising Groth16 proving + verifying across
//! all three circuits with the real Pool state machine.

use ark_bn254::Fr;
use ark_ff::{UniformRand, Zero};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use zkpool::circuits::{
    MembershipCircuit, SpendCircuit, TransferCircuit, TransferInputWitness, TransferOutputWitness,
};
use zkpool::note::Note;
use zkpool::params;
use zkpool::pool::Pool;

const DEPTH: usize = 8;

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(0xabcdef)
}

#[test]
fn membership_prove_and_verify() {
    let mut rng = rng();
    let params = params::setup_membership(DEPTH, &mut rng).unwrap();

    let mut tree = zkpool::merkle::MerkleTree::new(DEPTH);
    for i in 1u64..=12 {
        tree.insert(Fr::from(i)).unwrap();
    }
    let leaf = Fr::from(7u64);
    let proof = tree.proof(6).unwrap();

    let circuit = MembershipCircuit {
        depth: DEPTH,
        merkle_root: Some(tree.root()),
        leaf: Some(leaf),
        siblings: Some(proof.siblings),
        path_bits: Some(proof.path_bits),
    };
    let snark = params::prove_membership(&params, circuit, &mut rng).unwrap();
    params::verify(&params, &[tree.root()], &snark).unwrap();

    // Wrong root → verification fails.
    let bad_root = Fr::from(999u64);
    assert!(matches!(
        params::verify(&params, &[bad_root], &snark),
        Err(zkpool::Error::InvalidProof)
    ));
}

#[test]
fn spend_then_reject_replay_and_forgery() {
    let mut rng = rng();
    let sp = params::setup_spend(DEPTH, &mut rng).unwrap();
    let tp = params::setup_transfer(DEPTH, &mut rng).unwrap();
    let mut pool = Pool::with_depth(DEPTH, sp.clone(), tp);

    let note = Note::random(10, &mut rng);
    let receipt = pool.deposit(note.commitment()).unwrap();
    let merkle = pool.merkle_proof(receipt.leaf_index).unwrap();

    let recipient = Fr::from(0xcafeu64);
    let relayer = Fr::from(0xfaceu64);
    let rel_fee = 0u64;

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(recipient),
        value: Some(note.value),
        relayer_hash: Some(relayer),
        relayer_fee: Some(rel_fee),
        secret: Some(note.secret),
        siblings: Some(merkle.siblings.clone()),
        path_bits: Some(merkle.path_bits.clone()),
    };
    let proof = params::prove_spend(&sp, circuit, &mut rng).unwrap();
    pool.apply_spend(
        pool.root(),
        note.nullifier,
        recipient,
        note.value,
        relayer,
        rel_fee,
        &proof,
    )
    .unwrap();

    // Replay fails
    assert!(matches!(
        pool.apply_spend(
            pool.root(),
            note.nullifier,
            recipient,
            note.value,
            relayer,
            rel_fee,
            &proof
        ),
        Err(zkpool::Error::DoubleSpend)
    ));

    // Wrong value in public input → nullifier is already spent, so we see
    // DoubleSpend first (but the proof would also be invalid for fresh input).
    assert!(matches!(
        pool.apply_spend(
            pool.root(),
            note.nullifier,
            recipient,
            note.value + 1,
            relayer,
            rel_fee,
            &proof
        ),
        Err(zkpool::Error::DoubleSpend)
    ));
}

#[test]
fn spend_rejects_tampered_public_input() {
    let mut rng = rng();
    let sp = params::setup_spend(DEPTH, &mut rng).unwrap();
    let tp = params::setup_transfer(DEPTH, &mut rng).unwrap();
    let mut pool = Pool::with_depth(DEPTH, sp.clone(), tp);

    let note = Note::random(10, &mut rng);
    let receipt = pool.deposit(note.commitment()).unwrap();
    let merkle = pool.merkle_proof(receipt.leaf_index).unwrap();

    let circuit = SpendCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(Fr::from(1u64)),
        value: Some(note.value),
        relayer_hash: Some(Fr::from(7u64)),
        relayer_fee: Some(0),
        secret: Some(note.secret),
        siblings: Some(merkle.siblings),
        path_bits: Some(merkle.path_bits),
    };
    let proof = params::prove_spend(&sp, circuit, &mut rng).unwrap();

    // Verifier must reject a mismatched recipient.
    let verdict = params::verify(
        &sp,
        &SpendCircuit::public_inputs(
            pool.root(),
            note.nullifier,
            Fr::from(2u64),
            note.value,
            Fr::from(7u64),
            0,
        ),
        &proof,
    );
    assert!(matches!(verdict, Err(zkpool::Error::InvalidProof)));

    // Verifier must also reject a mismatched relayer_hash.
    let verdict2 = params::verify(
        &sp,
        &SpendCircuit::public_inputs(
            pool.root(),
            note.nullifier,
            Fr::from(1u64),
            note.value,
            Fr::from(8u64), // tampered relayer
            0,
        ),
        &proof,
    );
    assert!(matches!(verdict2, Err(zkpool::Error::InvalidProof)));
}

#[test]
fn transfer_balance_preservation_end_to_end() {
    let mut rng = rng();
    let sp = params::setup_spend(DEPTH, &mut rng).unwrap();
    let tp = params::setup_transfer(DEPTH, &mut rng).unwrap();
    let mut pool = Pool::with_depth(DEPTH, sp, tp.clone());

    let input = Note::new(1000, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let receipt = pool.deposit(input.commitment()).unwrap();

    let change = Note::new(400, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let payment = Note::new(595, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let fee = 5u64;

    let nfs = [input.nullifier, Fr::rand(&mut rng)];
    let cms = [change.commitment(), payment.commitment()];
    let merkle = pool.merkle_proof(receipt.leaf_index).unwrap();

    let circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(fee),
        inputs: [
            Some(TransferInputWitness {
                value: input.value,
                secret: input.secret,
                nullifier: input.nullifier,
                siblings: merkle.siblings,
                path_bits: merkle.path_bits,
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::zero(),
                nullifier: nfs[1],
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
    let proof = params::prove_transfer(&tp, circuit, &mut rng).unwrap();

    let indices = pool
        .apply_transfer(pool.root(), nfs, cms, fee, &proof)
        .unwrap();
    assert_eq!(indices.len(), 2);

    // Replay must fail (first nullifier already spent).
    assert!(matches!(
        pool.apply_transfer(pool.root(), nfs, cms, fee, &proof),
        Err(zkpool::Error::DoubleSpend)
    ));
}

#[test]
fn transfer_rejects_unbalanced_construction() {
    let mut rng = rng();
    let sp = params::setup_spend(DEPTH, &mut rng).unwrap();
    let tp = params::setup_transfer(DEPTH, &mut rng).unwrap();
    let mut pool = Pool::with_depth(DEPTH, sp, tp.clone());

    let input = Note::new(100, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let receipt = pool.deposit(input.commitment()).unwrap();
    let merkle = pool.merkle_proof(receipt.leaf_index).unwrap();

    // Outputs sum to 200 > input 100 → unsatisfiable.
    let c = Note::new(150, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let p = Note::new(50, Fr::rand(&mut rng), Fr::rand(&mut rng));

    let dummy_nullifier = Fr::rand(&mut rng);
    let nfs = [input.nullifier, dummy_nullifier];
    let cms = [c.commitment(), p.commitment()];

    let circuit = TransferCircuit {
        depth: DEPTH,
        merkle_root: Some(pool.root()),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(0),
        inputs: [
            Some(TransferInputWitness {
                value: input.value,
                secret: input.secret,
                nullifier: input.nullifier,
                siblings: merkle.siblings,
                path_bits: merkle.path_bits,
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
                value: c.value,
                secret: c.secret,
                nullifier: c.nullifier,
            }),
            Some(TransferOutputWitness {
                value: p.value,
                secret: p.secret,
                nullifier: p.nullifier,
            }),
        ],
    };
    // Groth16::prove does not validate satisfaction — the verifier does.
    // We expect a proof to be built but verification to fail.
    let proof = params::prove_transfer(&tp, circuit, &mut rng).unwrap();
    let verdict = pool.apply_transfer(pool.root(), nfs, cms, 0, &proof);
    assert!(
        matches!(verdict, Err(zkpool::Error::InvalidProof)),
        "verifier must reject unbalanced transfer, got {verdict:?}"
    );
}

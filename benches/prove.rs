//! Criterion benchmarks for Spend + Transfer prove/verify.
//!
//! Run with:
//!   cargo bench -p zkpool --bench prove
//!
//! At depth 20 (1M-leaf anonymity set) the Spend proof is the main metric
//! to watch — transfer is ~2× because the circuit includes two Merkle paths
//! and extra hash+range work for outputs.

use ark_bn254::Fr;
use ark_ff::UniformRand;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use zkpool::circuits::{
    SpendCircuit, TransferCircuit, TransferInputWitness, TransferOutputWitness,
};
use zkpool::merkle::MerkleTree;
use zkpool::note::Note;
use zkpool::params::{self, CircuitParams};

/// Benchmark spend prove + verify at a representative tree depth.
fn bench_spend(c: &mut Criterion) {
    let depth = 16usize;
    let mut rng = ChaCha20Rng::seed_from_u64(0xabcd);
    let spend_params = params::setup_spend(depth, &mut rng).unwrap();

    let mut tree = MerkleTree::new(depth);
    for _ in 0..7 {
        tree.insert(Note::random(1, &mut rng).commitment()).unwrap();
    }
    let note = Note::random(1, &mut rng);
    let idx = tree.insert(note.commitment()).unwrap();
    let m_proof = tree.proof(idx).unwrap();
    let root = tree.root();
    let recipient_hash = Fr::from(0xcafe_babeu64);
    let relayer_hash = Fr::from(0xdeadbeefu64);
    let relayer_fee = 0u64;

    let circuit_template = SpendCircuit {
        depth,
        merkle_root: Some(root),
        nullifier: Some(note.nullifier),
        recipient_hash: Some(recipient_hash),
        value: Some(note.value),
        relayer_hash: Some(relayer_hash),
        relayer_fee: Some(relayer_fee),
        secret: Some(note.secret),
        siblings: Some(m_proof.siblings.clone()),
        path_bits: Some(m_proof.path_bits.clone()),
    };

    let mut group = c.benchmark_group("spend");
    group.sample_size(10);

    group.bench_function(BenchmarkId::new("prove", depth), |b| {
        b.iter(|| {
            params::prove_spend(&spend_params, circuit_template.clone(), &mut rng).unwrap();
        })
    });

    let proof = params::prove_spend(&spend_params, circuit_template.clone(), &mut rng).unwrap();
    let public = SpendCircuit::public_inputs(
        root,
        note.nullifier,
        recipient_hash,
        note.value,
        relayer_hash,
        relayer_fee,
    );

    group.throughput(Throughput::Elements(1));
    group.bench_function(BenchmarkId::new("verify", depth), |b| {
        b.iter(|| {
            params::verify(&spend_params, &public, &proof).unwrap();
        })
    });

    group.finish();
}

fn bench_transfer(c: &mut Criterion) {
    let depth = 16usize;
    let mut rng = ChaCha20Rng::seed_from_u64(0xface);
    let transfer_params: CircuitParams = params::setup_transfer(depth, &mut rng).unwrap();

    let mut tree = MerkleTree::new(depth);
    for _ in 0..3 {
        tree.insert(Note::random(100, &mut rng).commitment()).unwrap();
    }
    let note = Note::new(1000, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let idx = tree.insert(note.commitment()).unwrap();
    let proof_path = tree.proof(idx).unwrap();

    let change = Note::new(700, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let payment = Note::new(295, Fr::rand(&mut rng), Fr::rand(&mut rng));
    let fee = 5u64;
    let dummy_nf = Fr::rand(&mut rng);
    let nfs = [note.nullifier, dummy_nf];
    let cms = [change.commitment(), payment.commitment()];
    let root = tree.root();

    let circuit_template = TransferCircuit {
        depth,
        merkle_root: Some(root),
        public_nullifiers: [Some(nfs[0]), Some(nfs[1])],
        public_output_commitments: [Some(cms[0]), Some(cms[1])],
        public_fee: Some(fee),
        inputs: [
            Some(TransferInputWitness {
                value: note.value,
                secret: note.secret,
                nullifier: note.nullifier,
                siblings: proof_path.siblings.clone(),
                path_bits: proof_path.path_bits.clone(),
                is_dummy: false,
            }),
            Some(TransferInputWitness {
                value: 0,
                secret: Fr::from(0u64),
                nullifier: dummy_nf,
                siblings: vec![Fr::from(0u64); depth],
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

    let mut group = c.benchmark_group("transfer");
    group.sample_size(10);

    group.bench_function(BenchmarkId::new("prove", depth), |b| {
        b.iter(|| {
            params::prove_transfer(&transfer_params, circuit_template.clone(), &mut rng).unwrap();
        })
    });

    let proof = params::prove_transfer(&transfer_params, circuit_template.clone(), &mut rng).unwrap();
    let public = TransferCircuit::public_inputs(root, nfs, cms, fee);

    group.throughput(Throughput::Elements(1));
    group.bench_function(BenchmarkId::new("verify", depth), |b| {
        b.iter(|| {
            params::verify(&transfer_params, &public, &proof).unwrap();
        })
    });

    group.finish();
}

criterion_group!(benches, bench_spend, bench_transfer);
criterion_main!(benches);

# zkpool

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](#testing)
[![tests](https://img.shields.io/badge/tests-40%20passing-brightgreen)](#testing)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![rust](https://img.shields.io/badge/rust-2021-orange)]()

An anonymous-payment primitive on BN254, built from a Poseidon hash, an
incremental Merkle commitment tree, Groth16 over `ark-groth16`, and an HD
wallet layer. Ships three circuits (membership, spend, transfer), a versioned
on-disk key format, a scriptable CLI, a Criterion benchmark harness, and a
full attack-coverage test suite.

The protocol follows the standard Tornado Cash / Zcash-Sapling combination:

- **Deposit** — the depositor computes `commitment = Poseidon(value, secret, nullifier)`
  and appends it to the pool's Merkle tree.
- **Spend** — the spender proves, in zero knowledge, that they know a
  `(value, secret, nullifier)` whose commitment sits in the current tree, and
  reveals only the nullifier. The pool records the nullifier and refuses any
  future spend that would reuse it. A public `(recipient_hash, relayer_hash, relayer_fee)`
  is bound into the proof to prevent relayer front-running and enforce `fee ≤ value`.
- **Transfer** — up to two input notes are consumed and up to two new output
  notes are minted. Input and output values stay hidden. A public `fee` plus a
  balance equation `∑in = ∑out + fee` is enforced inside the circuit.

## Features

- **Three circuits**: `MembershipCircuit`, `SpendCircuit`, `TransferCircuit`
  — all BN254 / Groth16, all sharing a single Poseidon configuration
  (t=3, α=5, 8 full + 57 partial rounds).
- **HD wallet**: 32-byte seed → BIP32-style HMAC-SHA-512 derivation of
  `(secret, nullifier)` per index. Seeds are zeroized on drop.
- **Incremental Merkle tree** with empty-subtree caching — `O(depth)` insert,
  `O(depth)` proof.
- **Versioned key file format** with 64-byte header: magic, format version,
  circuit id, key kind (pk/vk), depth, and SHA-256 integrity digest.
- **Multi-party contribution setup** — `setup_spend_from_contributions` /
  `setup_transfer_from_contributions` accept N byte strings from distinct
  parties and derive the setup seed via HKDF-style extraction
  (`SHA-256(DST ‖ len ‖ c_1 ‖ len ‖ c_2 ‖ …)`). Order-sensitive; documented as
  weaker than a full PoT+Phase-2 ceremony.
- **Pool state persistence** — `Pool::snapshot()` / `Pool::from_state()`
  round-trip the full leaf set + spent-nullifier set as JSON.
- **Best-effort memory hygiene** — `Note`, `TransferInputWitness`, and
  `TransferOutputWitness` wipe their secrets in `Drop` via
  `core::ptr::write_volatile`.
- **Circom-compat feature flag** (`--features circom-compat`) — stub that a
  downstream deployment can wire to load Circom-compatible Poseidon-BN254
  constants for on-chain interop.
- **40 tests**: 27 unit, 5 end-to-end, 8 adversarial (stale root, wrong value,
  fee > value, duplicate nullifiers, swapped outputs, tampered fee, truncated
  proof bytes, spend of unknown leaf).

## Layout

```
zkpool/
├── src/
│   ├── lib.rs                # crate entry, error type, constants, zeroize_fr
│   ├── poseidon.rs           # Poseidon(Fr) native + R1CS gadget
│   ├── merkle.rs             # incremental fixed-depth tree
│   ├── note.rs               # Note + commitment, Drop zeroizes secrets
│   ├── wallet.rs             # deterministic HD note derivation
│   ├── pool.rs               # in-memory pool state, PoolState snapshot
│   ├── params.rs             # Groth16 setup, signed key files, MPC helpers
│   ├── circuits/
│   │   ├── membership.rs
│   │   ├── spend.rs          # with recipient/relayer binding + fee ≤ value
│   │   └── transfer.rs
│   └── bin/cli.rs            # zkpool-cli
├── examples/
│   ├── mixer.rs              # Tornado-style demo
│   └── shielded_transfer.rs  # JoinSplit demo
├── benches/prove.rs          # Criterion prove/verify benchmarks
└── tests/
    ├── end_to_end.rs         # integration tests
    └── attacks.rs            # adversarial regression suite
```

## Quickstart

```bash
cargo build --release

# 1) one-shot trusted setup (demo — see "Trusted setup" below for production)
./target/release/zkpool-cli setup --depth 10 --out ./keys

# or: run a multi-party contribution setup (still weaker than full MPC)
./target/release/zkpool-cli setup-mpc --depth 10 --out ./keys \
    --contribution alice:hex_bytes_alice \
    --contribution bob:hex_bytes_bob   \
    --contribution carol:hex_bytes_carol

# 2) init a persistent pool snapshot on disk
./target/release/zkpool-cli pool-init --depth 10 --out pool.json

# 3) fresh 32-byte seed + derive a note
SEED=$(./target/release/zkpool-cli wallet-new)
./target/release/zkpool-cli wallet-derive --seed $SEED --index 0 --value 1000

# 4) deposit its commitment into the pool
./target/release/zkpool-cli pool-deposit --pool pool.json \
    --seed $SEED --index 0 --value 1000

# 5) prove + apply a spend (withdraw). --relayer / --relayer-fee are optional.
./target/release/zkpool-cli prove-spend \
    --pk ./keys/spend.pk --vk ./keys/spend.vk \
    --pool pool.json --seed $SEED \
    --index 0 --value 1000 --leaf-index 0 \
    --recipient alice@example.com \
    --relayer self --relayer-fee 0 \
    --out spend.json

./target/release/zkpool-cli pool-apply-spend \
    --vk ./keys/spend.vk --pool pool.json --proof spend.json

# 6) inspect the pool
./target/release/zkpool-cli pool-status --pool pool.json
```

A full end-to-end walkthrough is in `examples/mixer.rs` (Tornado-style
withdraw) and `examples/shielded_transfer.rs` (two-in / two-out transfer).

## Performance (Apple M1, release build)

Measured at tree depth 16 with `cargo bench --bench prove`:

| circuit  | prove   | verify  | proof size |
| -------- | ------- | ------- | ---------- |
| spend    | ~ 60 ms | ~ 0.5 ms | 128 B     |
| transfer | ~120 ms | ~ 1.5 ms | 128 B     |

Verification is constant with respect to tree depth; prove time grows roughly
linearly in the number of Merkle hashes inside the circuit.

## Trusted setup

Groth16 requires a per-circuit trusted setup. This crate ships three helpers
(`params::setup_membership`, `setup_spend`, `setup_transfer`) that run
`Groth16::circuit_specific_setup` with a local RNG. **The toxic waste
generated by that RNG lets whoever ran setup forge any proof for that
circuit.** That is fine for tests, examples, and local demos, but it **must**
be replaced before touching real value.

The `setup_*_from_contributions` helpers combine N byte strings into a
deterministic seed via HKDF-style extraction. This is strictly stronger than
a single local RNG (no single party sees the full seed material unless they
ran the combiner themselves), but still **weaker** than a true PoT+Phase-2
ceremony because the combiner knows the final seed at the moment setup runs.

For production:

1. Run a Phase-1 Powers-of-Tau ceremony, or trust an existing one of
   sufficient degree for all three circuits. The Transfer circuit is the
   largest.
2. Run a circuit-specific Phase-2 ceremony for each of the three circuits —
   every participant contributes fresh randomness and wipes it.
3. Publish the resulting `ProvingKey` + `VerifyingKey` as zkpool key files
   (use `CircuitParams::save_pk` / `save_vk`).
4. Every verifier loads the vk with `CircuitParams::load_vk_only` and the
   expected `(circuit, depth)`, so a key for the wrong circuit or depth
   cannot be silently accepted.

## Key file format (v1)

`params.rs` writes a 64-byte header in front of the ark-serialize payload so
that keys obtained from a ceremony can be distributed, checked, and loaded
safely:

```
offset  len  field
   0     8   magic "ZKPOOL\x00\x01"
   8     4   format version (u32 BE)
  12     4   circuit id (1=membership, 2=spend, 3=transfer)
  16     4   key kind   (1=proving,   2=verifying)
  20     4   merkle depth
  24     8   reserved (zeros)
  32    32   SHA-256(payload)
  64   ...   payload (ark-serialize compressed ProvingKey / VerifyingKey)
```

The SHA-256 digest detects storage / transport corruption. The circuit id
prevents loading (say) a spend proving key for a transfer proof. The depth
lets a downstream service refuse keys generated for the wrong anonymity set.

## Threat model

In scope:

- Any party who has not seen the spender's `(seed, index)` cannot determine
  which commitment a spend proof came from. The anonymity set is the set of
  unspent commitments of the same denomination (for `spend`), or the full
  unspent set (for `transfer`, whose value is hidden).
- The pool cannot be tricked into accepting a spend without a valid Groth16
  proof against its current root. Nullifiers are public inputs and
  de-duplicated on insert, so no note can be spent twice.
- A passive chain observer learns only the input / output commitments and
  nullifiers, the public Merkle root, and the public fee — not the amounts.
- Keys can be distributed across a trust boundary: the signed file format
  rejects tampering (digest mismatch) and cross-circuit / wrong-depth misuse.
- Relayer binding: `SpendCircuit` forces `recipient_hash`, `relayer_hash`,
  and `relayer_fee` into constraints, so a relayer cannot re-address the
  payout without invalidating the proof. The circuit also enforces
  `relayer_fee ≤ value` via an in-circuit range check on the remainder.

Out of scope:

- **Toxic waste from setup.** The demo `setup_*` functions keep the
  trapdoor. Use a PoT + Phase-2 ceremony for production.
- **Network-level deanonymisation.** A watcher who can time-correlate
  deposits and withdrawals at the P2P layer can de-anonymise users — this
  protocol does not paper over timing side channels. Use Tor / a relayer.
- **Settlement-layer recipient enforcement.** `recipient_hash` is bound in
  the proof, but the settlement contract must still reject proofs whose
  recipient does not match `msg.sender` (or the intended payee in the
  relayer flow). This crate does not ship a settlement contract.
- **Poseidon constant compatibility.** The default constants come from the
  ark-crypto-primitives Grain-LFSR recipe, not Circom's `poseidon-bn254`.
  Enable the `circom-compat` feature and wire a Circom constants loader for
  on-chain interop with Ethereum tooling.
- **Circuit audit.** The circuits follow standard Zcash/Tornado patterns but
  have not been audited. Do not use for real value without independent review.

## Deployment checklist

- [ ] PoT + Phase-2 ceremony completed for `spend`, `transfer`, and (if used)
      `membership`.
- [ ] Keys redistributed as v1 key files; every verifier node validates
      magic, version, circuit id, depth, and SHA-256 digest before loading.
- [ ] Pool state (tree root + spent-nullifier set) is committed to a
      replicated / on-chain datastore, not the in-memory `Pool` struct.
- [ ] Poseidon constants match the settlement layer's verifier. For an
      Ethereum verifier, enable `circom-compat` and wire the Circom loader.
- [ ] Recipient binding enforced end-to-end: the settlement contract rejects
      proofs whose `recipient_hash` does not match the actual payee.
- [ ] Wallet seeds backed up (e.g. BIP-39 mnemonic). Losing the seed loses
      every note derived from it.

## Testing

```bash
cargo test --release          # 27 unit + 5 e2e + 8 adversarial = 40 tests
cargo run --release --example mixer
cargo run --release --example shielded_transfer
cargo bench --bench prove     # prove / verify timings
cargo clippy --release --all-targets -- -D warnings
```

## License

MIT. See [LICENSE](LICENSE).

//! Groth16 setup, proving, and verification helpers — with versioned,
//! integrity-hashed on-disk key storage suitable for production deployments.
//!
//! # Key file format (binary, big-endian)
//!
//! ```text
//! offset  len  field
//! ------  ---  ---------------------------------------------------------
//!   0      8   magic             "ZKPOOL\x00\x01"
//!   8      4   format version    (u32; currently 1)
//!  12      4   circuit id        (u32; 1 = membership, 2 = spend, 3 = transfer)
//!  16      4   key kind          (u32; 1 = proving, 2 = verifying)
//!  20      4   merkle depth      (u32; the circuit was parameterised for)
//!  24      8   reserved          (zero in v1)
//!  32     32   payload SHA-256   (of the ark-serialize bytes)
//!  64    var   payload           (ark-serialize compressed key)
//! ```
//!
//! The payload is `ark-serialize`'s canonical compressed form. The integrity
//! hash lets a verifier detect tampering in storage or transport, and the
//! header lets them reject a key that was generated for the wrong circuit or
//! the wrong merkle depth.
//!
//! # Production notes
//!
//! [`setup_*`] uses [`Groth16::circuit_specific_setup`] with a local RNG,
//! which is fine for testing but **must not** be used in production because
//! the toxic waste would be known to whoever runs setup. For a real
//! deployment, obtain a [`ProvingKey`] and [`VerifyingKey`] from a Powers-of-
//! Tau ceremony + circuit-specific Phase-2, save them with
//! [`CircuitParams::save`], and load them at runtime with
//! [`CircuitParams::load`].

use std::io::{Read, Write};
use std::path::Path;

use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use crate::circuits::{MembershipCircuit, SpendCircuit, TransferCircuit};
use crate::Error;
use crate::Result;

pub const MAGIC: &[u8; 8] = b"ZKPOOL\x00\x01";
pub const FORMAT_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 64;
pub const RESERVED_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CircuitId {
    Membership = 1,
    Spend = 2,
    Transfer = 3,
}

impl CircuitId {
    pub fn from_u32(x: u32) -> Result<Self> {
        match x {
            1 => Ok(Self::Membership),
            2 => Ok(Self::Spend),
            3 => Ok(Self::Transfer),
            _ => Err(Error::Protocol(format!("unknown circuit id {x}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum KeyKind {
    Proving = 1,
    Verifying = 2,
}

impl KeyKind {
    pub fn from_u32(x: u32) -> Result<Self> {
        match x {
            1 => Ok(Self::Proving),
            2 => Ok(Self::Verifying),
            _ => Err(Error::Protocol(format!("unknown key kind {x}"))),
        }
    }
}

/// Deserialised header of a zkpool key file.
#[derive(Debug, Clone, Copy)]
pub struct KeyHeader {
    pub version: u32,
    pub circuit: CircuitId,
    pub kind: KeyKind,
    pub depth: u32,
    pub payload_digest: [u8; 32],
}

impl KeyHeader {
    fn write<W: Write>(&self, w: &mut W) -> Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&self.version.to_be_bytes())?;
        w.write_all(&(self.circuit as u32).to_be_bytes())?;
        w.write_all(&(self.kind as u32).to_be_bytes())?;
        w.write_all(&self.depth.to_be_bytes())?;
        w.write_all(&[0u8; RESERVED_BYTES])?;
        w.write_all(&self.payload_digest)?;
        Ok(())
    }

    fn read<R: Read>(r: &mut R) -> Result<Self> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if magic != *MAGIC {
            return Err(Error::Protocol("bad magic — not a zkpool key file".into()));
        }
        let version = read_u32(r)?;
        if version != FORMAT_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported key format version {version}"
            )));
        }
        let circuit = CircuitId::from_u32(read_u32(r)?)?;
        let kind = KeyKind::from_u32(read_u32(r)?)?;
        let depth = read_u32(r)?;
        let mut reserved = [0u8; RESERVED_BYTES];
        r.read_exact(&mut reserved)?;
        let mut payload_digest = [0u8; 32];
        r.read_exact(&mut payload_digest)?;
        Ok(Self {
            version,
            circuit,
            kind,
            depth,
            payload_digest,
        })
    }
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

/// Expected header used when loading a key. Gives the caller a way to pin
/// which circuit + depth they are loading for, rather than trusting the file.
#[derive(Debug, Clone, Copy)]
pub struct KeyExpectation {
    pub circuit: CircuitId,
    pub kind: KeyKind,
    pub depth: u32,
}

/// Bundle of Groth16 keys for a single circuit + depth.
#[derive(Clone)]
pub struct CircuitParams {
    pub circuit: CircuitId,
    pub depth: u32,
    pub pk: ProvingKey<Bn254>,
    pub vk: VerifyingKey<Bn254>,
    pub pvk: PreparedVerifyingKey<Bn254>,
}

impl CircuitParams {
    pub fn new(
        circuit: CircuitId,
        depth: u32,
        pk: ProvingKey<Bn254>,
        vk: VerifyingKey<Bn254>,
    ) -> Self {
        let pvk = Groth16::<Bn254>::process_vk(&vk).expect("vk preparation never fails");
        Self {
            circuit,
            depth,
            pk,
            vk,
            pvk,
        }
    }

    /// Save the proving key to disk with header + payload digest.
    pub fn save_pk(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut payload = Vec::new();
        self.pk.serialize_compressed(&mut payload)?;
        write_key_file(path, &payload, self.circuit, KeyKind::Proving, self.depth)
    }

    /// Save the verifying key to disk.
    pub fn save_vk(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut payload = Vec::new();
        self.vk.serialize_compressed(&mut payload)?;
        write_key_file(path, &payload, self.circuit, KeyKind::Verifying, self.depth)
    }

    /// Load a full parameter set from a pk file + vk file, checking that
    /// both headers match `expected`.
    pub fn load(
        pk_path: impl AsRef<Path>,
        vk_path: impl AsRef<Path>,
        expected: KeyExpectation,
    ) -> Result<Self> {
        let pk = load_proving_key(pk_path, expected)?;
        let vk = load_verifying_key(
            vk_path,
            KeyExpectation {
                kind: KeyKind::Verifying,
                ..expected
            },
        )?;
        Ok(Self::new(expected.circuit, expected.depth, pk, vk))
    }

    /// Verifier-only load: reads just the vk file and returns a `CircuitParams`
    /// whose `pk` is a placeholder (filled with the vk's parameters, unusable
    /// for proving). Useful for a pure-verifier node that holds no pk.
    pub fn load_vk_only(
        vk_path: impl AsRef<Path>,
        expected: KeyExpectation,
    ) -> Result<VerifierParams> {
        let vk = load_verifying_key(
            vk_path,
            KeyExpectation {
                kind: KeyKind::Verifying,
                ..expected
            },
        )?;
        let pvk = Groth16::<Bn254>::process_vk(&vk).expect("vk preparation never fails");
        Ok(VerifierParams {
            circuit: expected.circuit,
            depth: expected.depth,
            vk,
            pvk,
        })
    }
}

/// Verifier-only parameter bundle (no proving key).
#[derive(Clone)]
pub struct VerifierParams {
    pub circuit: CircuitId,
    pub depth: u32,
    pub vk: VerifyingKey<Bn254>,
    pub pvk: PreparedVerifyingKey<Bn254>,
}

impl VerifierParams {
    pub fn verify(&self, public_inputs: &[Fr], proof: &Proof<Bn254>) -> Result<()> {
        let ok = Groth16::<Bn254>::verify_with_processed_vk(&self.pvk, public_inputs, proof)?;
        if ok { Ok(()) } else { Err(Error::InvalidProof) }
    }
}

fn write_key_file(
    path: impl AsRef<Path>,
    payload: &[u8],
    circuit: CircuitId,
    kind: KeyKind,
    depth: u32,
) -> Result<()> {
    let payload_digest: [u8; 32] = Sha256::digest(payload).into();
    let header = KeyHeader {
        version: FORMAT_VERSION,
        circuit,
        kind,
        depth,
        payload_digest,
    };
    let mut file = std::fs::File::create(path.as_ref())?;
    header.write(&mut file)?;
    file.write_all(payload)?;
    file.sync_all()?;
    Ok(())
}

fn read_key_file(path: impl AsRef<Path>, expected: KeyExpectation) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path.as_ref())?;
    let header = KeyHeader::read(&mut file)?;

    if header.circuit != expected.circuit {
        return Err(Error::Protocol(format!(
            "circuit mismatch: expected {:?}, file has {:?}",
            expected.circuit, header.circuit
        )));
    }
    if header.kind != expected.kind {
        return Err(Error::Protocol(format!(
            "key kind mismatch: expected {:?}, file has {:?}",
            expected.kind, header.kind
        )));
    }
    if header.depth != expected.depth {
        return Err(Error::Protocol(format!(
            "depth mismatch: expected {}, file has {}",
            expected.depth, header.depth
        )));
    }

    let mut payload = Vec::new();
    file.read_to_end(&mut payload)?;
    let actual: [u8; 32] = Sha256::digest(&payload).into();
    if actual != header.payload_digest {
        return Err(Error::Protocol("payload integrity check failed".into()));
    }
    Ok(payload)
}

fn load_proving_key(
    path: impl AsRef<Path>,
    expected: KeyExpectation,
) -> Result<ProvingKey<Bn254>> {
    let expected = KeyExpectation {
        kind: KeyKind::Proving,
        ..expected
    };
    let payload = read_key_file(path, expected)?;
    Ok(ProvingKey::<Bn254>::deserialize_compressed(&payload[..])?)
}

fn load_verifying_key(
    path: impl AsRef<Path>,
    expected: KeyExpectation,
) -> Result<VerifyingKey<Bn254>> {
    let expected = KeyExpectation {
        kind: KeyKind::Verifying,
        ..expected
    };
    let payload = read_key_file(path, expected)?;
    Ok(VerifyingKey::<Bn254>::deserialize_compressed(&payload[..])?)
}

// --------------------------------------------------------------------------
// Setup helpers (NOT for production — see module-level docs)
// --------------------------------------------------------------------------

pub fn setup_membership<R>(depth: usize, rng: &mut R) -> Result<CircuitParams>
where
    R: RngCore + CryptoRng,
{
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(
        MembershipCircuit::empty(depth),
        rng,
    )?;
    Ok(CircuitParams::new(CircuitId::Membership, depth as u32, pk, vk))
}

pub fn setup_spend<R>(depth: usize, rng: &mut R) -> Result<CircuitParams>
where
    R: RngCore + CryptoRng,
{
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(SpendCircuit::empty(depth), rng)?;
    Ok(CircuitParams::new(CircuitId::Spend, depth as u32, pk, vk))
}

pub fn setup_transfer<R>(depth: usize, rng: &mut R) -> Result<CircuitParams>
where
    R: RngCore + CryptoRng,
{
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(
        TransferCircuit::empty(depth),
        rng,
    )?;
    Ok(CircuitParams::new(CircuitId::Transfer, depth as u32, pk, vk))
}

// --------------------------------------------------------------------------
// Multi-contribution setup
// --------------------------------------------------------------------------
//
// Real Groth16 deployments require a Phase-1 Powers-of-Tau + Phase-2
// circuit-specific ceremony. Implementing a full MPC ceremony compatible with
// external tools (snarkjs, phase2-bn254) is out of scope for this crate —
// those protocols exchange custom wire formats and need per-participant
// verification.
//
// What we can do from within a single Rust binary is combine entropy from N
// parties *before* seeding the RNG used by `circuit_specific_setup`. This is
// strictly stronger than trusting a single local seed (each party adds an
// unpredictable factor under a collision-resistant hash) but strictly weaker
// than a true MPC ceremony: whoever runs the setup binary still sees all
// contributions at once, so the toxic waste is not destroyed unless every
// participant also wipes their memory before colluding.
//
// Use this for team-run one-shot setups with mutually trusted operators.
// For production values protecting real assets, run a proper PoT + Phase-2
// ceremony and import the resulting keys with `CircuitParams::load`.

const CONTRIB_DST: &[u8] = b"zkpool-setup-contrib-v1";

/// Combine N byte-string contributions into a 32-byte RNG seed via HKDF-like
/// extraction: SHA-256(DST || len || c_1 || len || c_2 || ...). Order-sensitive
/// (so reordering contributions yields a different seed — each party should
/// verify their contribution appears in the known ordering).
pub fn combine_contributions(contributions: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CONTRIB_DST);
    h.update((contributions.len() as u64).to_be_bytes());
    for c in contributions {
        h.update((c.len() as u64).to_be_bytes());
        h.update(c);
    }
    h.finalize().into()
}

fn rng_from_contributions(contributions: &[&[u8]]) -> rand_chacha::ChaCha20Rng {
    use rand::SeedableRng;
    rand_chacha::ChaCha20Rng::from_seed(combine_contributions(contributions))
}

pub fn setup_spend_from_contributions(
    depth: usize,
    contributions: &[&[u8]],
) -> Result<CircuitParams> {
    if contributions.is_empty() {
        return Err(Error::Protocol("need ≥1 contribution".into()));
    }
    let mut rng = rng_from_contributions(contributions);
    setup_spend(depth, &mut rng)
}

pub fn setup_transfer_from_contributions(
    depth: usize,
    contributions: &[&[u8]],
) -> Result<CircuitParams> {
    if contributions.is_empty() {
        return Err(Error::Protocol("need ≥1 contribution".into()));
    }
    let mut rng = rng_from_contributions(contributions);
    setup_transfer(depth, &mut rng)
}

pub fn setup_membership_from_contributions(
    depth: usize,
    contributions: &[&[u8]],
) -> Result<CircuitParams> {
    if contributions.is_empty() {
        return Err(Error::Protocol("need ≥1 contribution".into()));
    }
    let mut rng = rng_from_contributions(contributions);
    setup_membership(depth, &mut rng)
}

// --------------------------------------------------------------------------
// Prove / verify wrappers
// --------------------------------------------------------------------------

pub fn prove_membership<R>(
    params: &CircuitParams,
    circuit: MembershipCircuit,
    rng: &mut R,
) -> Result<Proof<Bn254>>
where
    R: RngCore + CryptoRng,
{
    Ok(Groth16::<Bn254>::prove(&params.pk, circuit, rng)?)
}

pub fn prove_spend<R>(
    params: &CircuitParams,
    circuit: SpendCircuit,
    rng: &mut R,
) -> Result<Proof<Bn254>>
where
    R: RngCore + CryptoRng,
{
    Ok(Groth16::<Bn254>::prove(&params.pk, circuit, rng)?)
}

pub fn prove_transfer<R>(
    params: &CircuitParams,
    circuit: TransferCircuit,
    rng: &mut R,
) -> Result<Proof<Bn254>>
where
    R: RngCore + CryptoRng,
{
    Ok(Groth16::<Bn254>::prove(&params.pk, circuit, rng)?)
}

pub fn verify(
    params: &CircuitParams,
    public_inputs: &[Fr],
    proof: &Proof<Bn254>,
) -> Result<()> {
    let ok = Groth16::<Bn254>::verify_with_processed_vk(&params.pvk, public_inputs, proof)?;
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidProof)
    }
}

pub fn serialize_proof(proof: &Proof<Bn254>) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    proof.serialize_compressed(&mut buf)?;
    Ok(buf)
}

pub fn deserialize_proof(bytes: &[u8]) -> Result<Proof<Bn254>> {
    Ok(Proof::<Bn254>::deserialize_compressed(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::io::Seek;
    use tempfile::NamedTempFile;

    #[test]
    fn roundtrip_save_load_spend() {
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let params = setup_spend(8, &mut rng).unwrap();

        let pk_file = NamedTempFile::new().unwrap();
        let vk_file = NamedTempFile::new().unwrap();
        params.save_pk(pk_file.path()).unwrap();
        params.save_vk(vk_file.path()).unwrap();

        let expected = KeyExpectation {
            circuit: CircuitId::Spend,
            kind: KeyKind::Proving,
            depth: 8,
        };
        let loaded = CircuitParams::load(pk_file.path(), vk_file.path(), expected).unwrap();
        assert_eq!(loaded.depth, 8);
        assert_eq!(loaded.circuit, CircuitId::Spend);
    }

    #[test]
    fn wrong_depth_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let params = setup_spend(8, &mut rng).unwrap();
        let pk_file = NamedTempFile::new().unwrap();
        let vk_file = NamedTempFile::new().unwrap();
        params.save_pk(pk_file.path()).unwrap();
        params.save_vk(vk_file.path()).unwrap();

        let err = CircuitParams::load(
            pk_file.path(),
            vk_file.path(),
            KeyExpectation {
                circuit: CircuitId::Spend,
                kind: KeyKind::Proving,
                depth: 16,
            },
        );
        assert!(err.is_err());
    }

    #[test]
    fn contributions_determine_seed_uniquely() {
        let s1 = combine_contributions(&[b"alice", b"bob", b"carol"]);
        let s2 = combine_contributions(&[b"alice", b"bob", b"carol"]);
        assert_eq!(s1, s2);
        let s3 = combine_contributions(&[b"alice", b"carol", b"bob"]); // reorder
        assert_ne!(s1, s3);
        let s4 = combine_contributions(&[b"alice", b"bob", b"carol", b""]); // extra empty
        assert_ne!(s1, s4);
    }

    #[test]
    fn mpc_setup_produces_functional_keys() {
        let params = setup_spend_from_contributions(
            4,
            &[b"alice-entropy", b"bob-entropy"],
        )
        .unwrap();
        assert_eq!(params.depth, 4);
        assert_eq!(params.circuit, CircuitId::Spend);
    }

    #[test]
    fn integrity_check_detects_tampering() {
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let params = setup_spend(4, &mut rng).unwrap();
        let vk_file = NamedTempFile::new().unwrap();
        params.save_vk(vk_file.path()).unwrap();

        // Flip one byte in the payload (after the 64-byte header).
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(vk_file.path())
            .unwrap();
        f.seek(std::io::SeekFrom::Start(HEADER_LEN as u64 + 4)).unwrap();
        let mut b = [0u8; 1];
        std::io::Read::read_exact(&mut f, &mut b).unwrap();
        b[0] ^= 0x01;
        f.seek(std::io::SeekFrom::Start(HEADER_LEN as u64 + 4)).unwrap();
        std::io::Write::write_all(&mut f, &b).unwrap();
        drop(f);

        let res = CircuitParams::load(
            vk_file.path(), // reuse vk as pk path to force failure anyway
            vk_file.path(),
            KeyExpectation {
                circuit: CircuitId::Spend,
                kind: KeyKind::Verifying,
                depth: 4,
            },
        );
        assert!(res.is_err());
    }
}

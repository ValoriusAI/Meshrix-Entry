//! Post-quantum NIST Security Category 5 keypair, signature, and KEM primitives:
//! - Digital signatures: FIPS 204 `ML-DSA-87` (`MlDsa87`, pure mode `ctx = b""`,
//!   raw 2,592-byte public key / 3,456 standard Base64 chars, raw 4,627-byte
//!   signature / 6,172 standard Base64 chars).
//! - Key encapsulation: FIPS 203 `ML-KEM-1024` (`MlKem1024`, raw 1,568-byte
//!   encapsulation key and 1,568-byte ciphertext).
//! - KDF & digests: `HKDF-SHA-512` (plus `HKDF-SHA-256` for existing encrypted
//!   local file-custody compatibility) and `SHA-256` / `SHA-512`.

use hkdf::Hkdf;
use ml_dsa::{
    EncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa87, Signature as MlDsaSignature,
    SignatureEncoding as _, Signer as _, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    ml_kem_1024::Ciphertext as MlKem1024Ciphertext, Decapsulate as _, EncapsulationKey1024,
    Key as MlKemKey, MlKem1024, Seed as MlKemSeed, B32,
};
use rand::Rng;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::b64::{b64_std_encode, b64u_encode};
use crate::error::{entry_error, Result};

pub const ENTRY_KDF_SALT: &[u8] = b"meshrix/entry/recovery-root/v1";
pub const ENTRY_PQ_KDF_SALT: &[u8] = b"meshrix/entry/pq-kdf-root/v2";

pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;
pub const ML_DSA_87_PUBLIC_KEY_BASE64_CHARS: usize = 3_456;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;
pub const ML_DSA_87_SIGNATURE_BASE64_CHARS: usize = 6_172;
pub const ML_DSA_87_SEED_BYTES: usize = 32;
pub const ML_DSA_87_MAX_MESSAGE_BYTES: usize = 262_144;

pub const ML_DSA_87_SPKI_DER_BYTES: usize = 2_614;
pub const ML_DSA_87_PKCS8_SEED_DER_BYTES: usize = 54;

/// ASN.1 NIST FIPS 204 `id-ml-dsa-87` SubjectPublicKeyInfo DER header (22 bytes)
/// preceding the 2,592-byte raw verifying key.
pub const ML_DSA_87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// ASN.1 NIST FIPS 204 `id-ml-dsa-87` PKCS#8 v1 seed-form DER header (22 bytes)
/// preceding a 32-byte private seed.
pub const ML_DSA_87_PKCS8_SEED_PREFIX: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x13, 0x04, 0x22, 0x80, 0x20,
];

pub const ML_KEM_1024_PUBLIC_KEY_BYTES: usize = 1_568;
pub const ML_KEM_1024_CIPHERTEXT_BYTES: usize = 1_568;
pub const ML_KEM_1024_SEED_BYTES: usize = 64;
pub const ML_KEM_1024_SHARED_SECRET_BYTES: usize = 32;

/// Constant-time byte slice equality check.
#[must_use]
pub fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Device `ML-DSA-87` keypair backed by a zeroized 32-byte FIPS 204 seed.
#[derive(Clone)]
pub struct MlDsa87Keypair {
    seed: [u8; ML_DSA_87_SEED_BYTES],
    signing_key: MlDsaSigningKey<MlDsa87>,
}

impl Drop for MlDsa87Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for MlDsa87Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa87Keypair")
            .field("public_key_bytes", &ML_DSA_87_PUBLIC_KEY_BYTES)
            .finish_non_exhaustive()
    }
}

impl MlDsa87Keypair {
    pub fn signing_key(&self) -> &MlDsaSigningKey<MlDsa87> {
        &self.signing_key
    }

    pub fn public_key_raw(&self) -> Vec<u8> {
        self.signing_key.verifying_key().to_bytes().to_vec()
    }

    /// Raw 2,592-byte public key encoded as 3,456-char canonical standard Base64.
    pub fn public_key_b64(&self) -> String {
        b64_std_encode(&self.public_key_raw())
    }

    /// PKCS#8 seed-form DER (54 bytes) suitable for OS or encrypted-file custody.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        mldsa87_pkcs8_seed_der(&self.seed)
    }

    /// Deterministic FIPS 204 pure-mode (`ctx = b""`) signature (4,627 bytes).
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        sign_mldsa87(&self.signing_key, message)
    }
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rng().fill(buf.as_mut_slice());
    buf
}

pub fn generate_mldsa87_keypair() -> MlDsa87Keypair {
    let mut seed = [0u8; ML_DSA_87_SEED_BYTES];
    rand::rng().fill(&mut seed);
    let signing_key = MlDsaSigningKey::<MlDsa87>::from_seed(&seed.into());
    let kp = MlDsa87Keypair { seed, signing_key };
    seed.zeroize();
    kp
}

pub fn mldsa87_keypair_from_seed(seed: &[u8; ML_DSA_87_SEED_BYTES]) -> Result<MlDsa87Keypair> {
    let signing_key = MlDsaSigningKey::<MlDsa87>::from_seed(&(*seed).into());
    Ok(MlDsa87Keypair {
        seed: *seed,
        signing_key,
    })
}

pub fn mldsa87_pkcs8_seed_der(seed: &[u8; ML_DSA_87_SEED_BYTES]) -> Vec<u8> {
    let mut der = Vec::with_capacity(ML_DSA_87_PKCS8_SEED_DER_BYTES);
    der.extend_from_slice(&ML_DSA_87_PKCS8_SEED_PREFIX);
    der.extend_from_slice(seed);
    der
}

/// Rebuild an `ML-DSA-87` keypair from 54-byte PKCS#8 seed-form DER or a raw 32-byte seed.
pub fn mldsa87_keypair_from_pkcs8(der: &[u8]) -> Result<MlDsa87Keypair> {
    let invalid = || {
        entry_error(
            "custody_payload_invalid",
            "Custodied key is not valid PKCS#8 ML-DSA-87 seed material.",
        )
    };
    let mut seed: [u8; ML_DSA_87_SEED_BYTES] = if der.len() == ML_DSA_87_PKCS8_SEED_DER_BYTES
        && constant_time_bytes_eq(
            &der[..ML_DSA_87_PKCS8_SEED_PREFIX.len()],
            &ML_DSA_87_PKCS8_SEED_PREFIX,
        ) {
        der[ML_DSA_87_PKCS8_SEED_PREFIX.len()..]
            .try_into()
            .map_err(|_| invalid())?
    } else if der.len() == ML_DSA_87_SEED_BYTES {
        der.try_into().map_err(|_| invalid())?
    } else {
        return Err(invalid());
    };
    let res = mldsa87_keypair_from_seed(&seed);
    seed.zeroize();
    res
}

/// Wrap a raw 2,592-byte `ML-DSA-87` public key into 2,614-byte SubjectPublicKeyInfo DER.
pub fn raw_public_key_to_spki_der(public: &[u8]) -> Result<Vec<u8>> {
    if public.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(entry_error(
            "mldsa87_public_key_length_invalid",
            "Expected a raw 2,592-byte ML-DSA-87 public key.",
        ));
    }
    let mut der = Vec::with_capacity(ML_DSA_87_SPKI_DER_BYTES);
    der.extend_from_slice(&ML_DSA_87_SPKI_PREFIX);
    der.extend_from_slice(public);
    Ok(der)
}

/// Strip the 22-byte ASN.1 SPKI DER header from a 2,614-byte `ML-DSA-87` SPKI public key.
pub fn extract_raw_public_key_from_spki_der(spki_der: &[u8]) -> Result<Vec<u8>> {
    if spki_der.len() != ML_DSA_87_SPKI_DER_BYTES
        || !constant_time_bytes_eq(
            &spki_der[..ML_DSA_87_SPKI_PREFIX.len()],
            &ML_DSA_87_SPKI_PREFIX,
        )
    {
        return Err(entry_error(
            "mldsa87_spki_invalid",
            "Expected a 2,614-byte ML-DSA-87 SubjectPublicKeyInfo DER payload.",
        ));
    }
    Ok(spki_der[ML_DSA_87_SPKI_PREFIX.len()..].to_vec())
}

/// `fp.` + base64url(sha256(SPKI DER of raw ML-DSA-87 public key)).
pub fn spki_sha256_fingerprint_raw(public: &[u8]) -> Result<String> {
    let spki = raw_public_key_to_spki_der(public)?;
    Ok(spki_sha256_fingerprint_der(&spki))
}

pub fn spki_sha256_fingerprint_der(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    format!("fp.{}", b64u_encode(&digest))
}

pub fn sign_mldsa87(signing_key: &MlDsaSigningKey<MlDsa87>, data: &[u8]) -> Vec<u8> {
    let sig: MlDsaSignature<MlDsa87> = signing_key.sign(data);
    sig.to_bytes().to_vec()
}

/// Verify a raw 2,592-byte `ML-DSA-87` public key and raw 4,627-byte signature
/// over `data` in FIPS 204 pure mode (`ctx = b""`).
#[must_use]
pub fn verify_mldsa87_bool(public: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if public.len() != ML_DSA_87_PUBLIC_KEY_BYTES
        || signature.len() != ML_DSA_87_SIGNATURE_BYTES
        || data.len() > ML_DSA_87_MAX_MESSAGE_BYTES
    {
        return false;
    }
    let Ok(encoded_key) = EncodedVerifyingKey::<MlDsa87>::try_from(public) else {
        return false;
    };
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&encoded_key);
    let Ok(parsed_sig) = MlDsaSignature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    vk.verify_with_context(data, b"", &parsed_sig)
}

pub fn verify_mldsa87(public: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    if verify_mldsa87_bool(public, data, signature) {
        Ok(())
    } else {
        Err(entry_error(
            "signature_invalid",
            "ML-DSA-87 signature verification failed.",
        ))
    }
}

/// `ML-KEM-1024` (FIPS 203 Category 5) keypair for post-quantum key encapsulation.
#[derive(Clone)]
pub struct MlKem1024Keypair {
    seed: [u8; ML_KEM_1024_SEED_BYTES],
    public_key: Vec<u8>,
}

impl Drop for MlKem1024Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for MlKem1024Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem1024Keypair")
            .field("public_key_bytes", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl MlKem1024Keypair {
    pub fn public_key_raw(&self) -> &[u8] {
        &self.public_key
    }

    pub fn public_key_b64(&self) -> String {
        b64_std_encode(&self.public_key)
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; ML_KEM_1024_SHARED_SECRET_BYTES]> {
        mlkem1024_decapsulate(&self.seed, ciphertext)
    }
}

pub fn generate_mlkem1024_keypair() -> MlKem1024Keypair {
    let mut seed = [0u8; ML_KEM_1024_SEED_BYTES];
    rand::rng().fill(&mut seed);
    let kp = mlkem1024_from_seed(&seed);
    seed.zeroize();
    kp
}

pub fn mlkem1024_from_seed(seed: &[u8; ML_KEM_1024_SEED_BYTES]) -> MlKem1024Keypair {
    let (_, ek) = <MlKem1024 as ml_kem::FromSeed>::from_seed(&MlKemSeed::from(*seed));
    MlKem1024Keypair {
        seed: *seed,
        public_key: ek.to_bytes().to_vec(),
    }
}

pub fn mlkem1024_encapsulate(
    encapsulation_key: &[u8],
    entropy: &[u8; 32],
) -> Result<(Vec<u8>, [u8; ML_KEM_1024_SHARED_SECRET_BYTES])> {
    if encapsulation_key.len() != ML_KEM_1024_PUBLIC_KEY_BYTES {
        return Err(entry_error(
            "mlkem1024_public_key_invalid",
            "Expected a raw 1,568-byte ML-KEM-1024 encapsulation key.",
        ));
    }
    let encoded = MlKemKey::<EncapsulationKey1024>::try_from(encapsulation_key).map_err(|_| {
        entry_error(
            "mlkem1024_public_key_invalid",
            "Malformed ML-KEM-1024 encapsulation key.",
        )
    })?;
    let ek = EncapsulationKey1024::new(&encoded).map_err(|_| {
        entry_error(
            "mlkem1024_public_key_invalid",
            "Invalid ML-KEM-1024 encapsulation key modulus.",
        )
    })?;
    let (ct, shared) = ek.encapsulate_deterministic(&B32::from(*entropy));
    Ok((ct.to_vec(), shared.into()))
}

pub fn mlkem1024_decapsulate(
    seed: &[u8; ML_KEM_1024_SEED_BYTES],
    ciphertext: &[u8],
) -> Result<[u8; ML_KEM_1024_SHARED_SECRET_BYTES]> {
    if ciphertext.len() != ML_KEM_1024_CIPHERTEXT_BYTES {
        return Err(entry_error(
            "mlkem1024_ciphertext_invalid",
            "Expected a 1,568-byte ML-KEM-1024 ciphertext.",
        ));
    }
    let ct = MlKem1024Ciphertext::try_from(ciphertext).map_err(|_| {
        entry_error(
            "mlkem1024_ciphertext_invalid",
            "Malformed ML-KEM-1024 ciphertext.",
        )
    })?;
    let (dk, _) = <MlKem1024 as ml_kem::FromSeed>::from_seed(&MlKemSeed::from(*seed));
    Ok(dk.decapsulate(&ct).into())
}

/// HKDF-SHA-256 retained for encrypted local file-custody wrap-secret compatibility.
pub fn hkdf_label(key: &[u8], label: &str, out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(Some(ENTRY_KDF_SALT), key);
    let mut out = vec![0u8; out_len];
    hk.expand(label.as_bytes(), &mut out).map_err(|_| {
        entry_error(
            "kdf_invalid_length",
            "HKDF-SHA-256 output length is invalid.",
        )
    })?;
    Ok(out)
}

/// HKDF-SHA-512 for post-quantum Category 5 symmetric key derivation.
pub fn hkdf_sha512_label(key: &[u8], label: &str, out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha512>::new(Some(ENTRY_PQ_KDF_SALT), key);
    let mut out = vec![0u8; out_len];
    hk.expand(label.as_bytes(), &mut out).map_err(|_| {
        entry_error(
            "kdf_invalid_length",
            "HKDF-SHA-512 output length is invalid.",
        )
    })?;
    Ok(out)
}

pub fn generate_opaque_id() -> String {
    let mut buf = [0u8; 9];
    rand::rng().fill(&mut buf);
    b64u_encode(&buf)
}

pub fn generate_device_id() -> String {
    format!("dev.entry.{}", generate_opaque_id())
}

pub fn generate_nonce() -> String {
    let mut buf = [0u8; 24];
    rand::rng().fill(&mut buf);
    b64u_encode(&buf)
}

pub fn sha256_b64u(data: &[u8]) -> String {
    b64u_encode(&Sha256::digest(data))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha512_hex(data: &[u8]) -> String {
    let d = Sha512::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_keypair_roundtrip_via_pkcs8_and_spki() {
        let kp = generate_mldsa87_keypair();
        assert_eq!(kp.public_key_raw().len(), ML_DSA_87_PUBLIC_KEY_BYTES);
        assert_eq!(kp.public_key_b64().len(), ML_DSA_87_PUBLIC_KEY_BASE64_CHARS);

        let der = kp.to_pkcs8_der();
        assert_eq!(der.len(), ML_DSA_87_PKCS8_SEED_DER_BYTES);
        let back = mldsa87_keypair_from_pkcs8(&der).unwrap();
        assert_eq!(kp.public_key_raw(), back.public_key_raw());

        let sig = kp.sign(b"post-quantum-message");
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_BYTES);
        verify_mldsa87(&kp.public_key_raw(), b"post-quantum-message", &sig).unwrap();
        assert!(verify_mldsa87(&kp.public_key_raw(), b"tampered", &sig).is_err());

        let spki = raw_public_key_to_spki_der(&kp.public_key_raw()).unwrap();
        assert_eq!(spki.len(), ML_DSA_87_SPKI_DER_BYTES);
        assert_eq!(
            extract_raw_public_key_from_spki_der(&spki).unwrap(),
            kp.public_key_raw()
        );
        assert!(spki_sha256_fingerprint_raw(&kp.public_key_raw())
            .unwrap()
            .starts_with("fp."));
        assert!(mldsa87_keypair_from_pkcs8(&der[..40]).is_err());
    }

    #[test]
    fn mlkem1024_encapsulate_and_decapsulate_roundtrip() {
        let kp = generate_mlkem1024_keypair();
        assert_eq!(kp.public_key_raw().len(), ML_KEM_1024_PUBLIC_KEY_BYTES);
        let entropy = [0x5au8; 32];
        let (ct, shared_sender) = mlkem1024_encapsulate(kp.public_key_raw(), &entropy).unwrap();
        assert_eq!(ct.len(), ML_KEM_1024_CIPHERTEXT_BYTES);
        let shared_receiver = kp.decapsulate(&ct).unwrap();
        assert_eq!(shared_sender, shared_receiver);
    }

    #[test]
    fn hkdf_sha256_and_sha512_deterministic() {
        let ikm = [0x11u8; 32];
        assert_eq!(
            hkdf_label(&ikm, "l", 32).unwrap(),
            hkdf_label(&ikm, "l", 32).unwrap()
        );
        assert_ne!(
            hkdf_label(&ikm, "l", 32).unwrap(),
            hkdf_label(&ikm, "o", 32).unwrap()
        );
        let pq = hkdf_sha512_label(&ikm, "pq", 64).unwrap();
        assert_eq!(pq.len(), 64);
        assert_eq!(pq, hkdf_sha512_label(&ikm, "pq", 64).unwrap());
    }
}

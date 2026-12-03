// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Key Encapsulation Mechanism (KEM) algorithms
//!
//! HPKE Base mode with two suites, both using HKDF-SHA256 + ChaCha20-Poly1305:
//! DHKEM(X25519, HKDF-SHA256) and the X-Wing hybrid KEM (MLKEM768-X25519).

use crate::crypto::build_crypto_operation_error;
use crate::crypto::rng::{generate_secret_array, hpke_sender_setup_rng, BufferedCryptoRng};
use crate::crypto::types::data::{Aad, Ciphertext, Enc, Info, Plaintext};
use crate::model::wire::jwk;
use crate::Result;
use hpke::{
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{X25519HkdfSha256, XWing as XWingKem},
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// X25519 secret key with Zeroizing memory protection
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey(Zeroizing<[u8; 32]>);

impl X25519SecretKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}

/// X25519 public key
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X25519PublicKey([u8; 32]);

impl X25519PublicKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Create X25519PublicKey from bytes
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Size in bytes of a serialized KEM secret key. Both suites use 32 bytes:
/// the X25519 scalar and the X-Wing seed.
pub const KEM_SECRET_KEY_SIZE: usize = 32;
/// Size in bytes of an X-Wing public key.
pub const XWING_PUBLIC_KEY_SIZE: usize = 1216;
/// Size in bytes of an X25519 encapsulated key.
pub const X25519_ENC_SIZE: usize = 32;
/// Size in bytes of an X-Wing encapsulated key.
pub const XWING_ENC_SIZE: usize = 1120;

/// Random bytes drawn by one X25519 encapsulation.
const X25519_ENCAP_RNG_SIZE: usize = 32;
/// Random bytes drawn by one X-Wing encapsulation.
const XWING_ENCAP_RNG_SIZE: usize = 64;

/// KEM suite selector for key generation and derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemKeyKind {
    XWing,
    X25519,
}

impl KemKeyKind {
    /// The suite name shown to users and used in key documents.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::XWing => jwk::ALGORITHM_MLKEM768_X25519,
            Self::X25519 => jwk::CURVE_X25519,
        }
    }
}

/// X-Wing secret key (32-byte seed) with Zeroizing memory protection
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XWingSecretKey(Zeroizing<[u8; KEM_SECRET_KEY_SIZE]>);

impl XWingSecretKey {
    pub fn as_bytes(&self) -> &[u8; KEM_SECRET_KEY_SIZE] {
        &self.0
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; KEM_SECRET_KEY_SIZE]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(bytes: Zeroizing<[u8; KEM_SECRET_KEY_SIZE]>) -> Self {
        Self(bytes)
    }
}

/// X-Wing public key
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingPublicKey(Box<[u8; XWING_PUBLIC_KEY_SIZE]>);

impl XWingPublicKey {
    pub fn as_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Create an XWingPublicKey from a byte slice of exactly 1216 bytes.
    ///
    /// The ML-KEM part must also pass the FIPS 203 modulus check.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        <XWingKem as KemTrait>::PublicKey::from_bytes(bytes)
            .map_err(|_| build_crypto_operation_error("Invalid X-Wing public key"))?;
        let array: Box<[u8; XWING_PUBLIC_KEY_SIZE]> = bytes
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| build_crypto_operation_error("Invalid X-Wing public key length"))?;
        Ok(Self(array))
    }
}

/// Secret key of either supported KEM suite
pub enum KemSecretKey {
    X25519(X25519SecretKey),
    XWing(XWingSecretKey),
}

// Every variant zeroizes its own memory on drop.
impl ZeroizeOnDrop for KemSecretKey {}

impl KemSecretKey {
    pub fn kind(&self) -> KemKeyKind {
        match self {
            Self::X25519(_) => KemKeyKind::X25519,
            Self::XWing(_) => KemKeyKind::XWing,
        }
    }
}

/// Public key of either supported KEM suite
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemPublicKey {
    X25519(X25519PublicKey),
    XWing(XWingPublicKey),
}

impl KemPublicKey {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::X25519(key) => key.as_bytes(),
            Self::XWing(key) => key.as_bytes(),
        }
    }

    pub fn kind(&self) -> KemKeyKind {
        match self {
            Self::X25519(_) => KemKeyKind::X25519,
            Self::XWing(_) => KemKeyKind::XWing,
        }
    }

    /// Whether both keys are the same key: same suite and equal bytes, compared in constant time.
    pub fn ct_matches(&self, other: &Self) -> bool {
        self.kind() == other.kind() && bool::from(self.as_slice().ct_eq(other.as_slice()))
    }
}

type X25519Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type Aead = ChaCha20Poly1305;

fn invalid_secret_key_error() -> crate::Error {
    build_crypto_operation_error("Invalid recipient secret key")
}

fn serialize_private_key<K: KemTrait>(
    private_key: &K::PrivateKey,
) -> Zeroizing<[u8; KEM_SECRET_KEY_SIZE]> {
    let mut bytes = Zeroizing::new([0u8; KEM_SECRET_KEY_SIZE]);
    private_key.write_exact(bytes.as_mut());
    bytes
}

fn derive_raw_keypair<K: KemTrait>(
    keying_material: &[u8],
) -> (Zeroizing<[u8; KEM_SECRET_KEY_SIZE]>, Vec<u8>) {
    let (secret_key, public_key) = K::derive_keypair(keying_material);
    (
        serialize_private_key::<K>(&secret_key),
        public_key.to_bytes().to_vec(),
    )
}

fn derive_raw_public_key<K: KemTrait>(secret_key: &[u8]) -> Result<Vec<u8>> {
    let secret_key_hpke =
        K::PrivateKey::from_bytes(secret_key).map_err(|_| invalid_secret_key_error())?;
    Ok(K::sk_to_pk(&secret_key_hpke).to_bytes().to_vec())
}

fn build_secret_key(kind: KemKeyKind, bytes: Zeroizing<[u8; KEM_SECRET_KEY_SIZE]>) -> KemSecretKey {
    match kind {
        KemKeyKind::X25519 => KemSecretKey::X25519(X25519SecretKey::from_zeroizing(bytes)),
        KemKeyKind::XWing => KemSecretKey::XWing(XWingSecretKey::from_zeroizing(bytes)),
    }
}

fn build_public_key(kind: KemKeyKind, bytes: &[u8]) -> Result<KemPublicKey> {
    match kind {
        KemKeyKind::X25519 => {
            let array = bytes
                .try_into()
                .map_err(|_| build_crypto_operation_error("Invalid X25519 public key length"))?;
            Ok(KemPublicKey::X25519(X25519PublicKey::from_bytes(array)))
        }
        KemKeyKind::XWing => Ok(KemPublicKey::XWing(XWingPublicKey::from_slice(bytes)?)),
    }
}

/// Derive a key pair of the given suite deterministically from input keying material.
pub(crate) fn derive_keypair(
    kind: KemKeyKind,
    keying_material: &[u8],
) -> Result<(KemSecretKey, KemPublicKey)> {
    let (secret_bytes, public_bytes) = match kind {
        KemKeyKind::X25519 => derive_raw_keypair::<X25519Kem>(keying_material),
        KemKeyKind::XWing => derive_raw_keypair::<XWingKem>(keying_material),
    };
    Ok((
        build_secret_key(kind, secret_bytes),
        build_public_key(kind, &public_bytes)?,
    ))
}

/// Generate a new key pair of the given suite using the HPKE KEM implementation.
pub fn generate_keypair(kind: KemKeyKind) -> Result<(KemSecretKey, KemPublicKey)> {
    let keying_material = generate_secret_array::<KEM_SECRET_KEY_SIZE>()?;
    derive_keypair(kind, keying_material.as_ref())
}

/// Derive the public key for a secret key.
pub fn derive_public_key_from_secret(secret_key: &KemSecretKey) -> Result<KemPublicKey> {
    let public_bytes = match secret_key {
        KemSecretKey::X25519(key) => derive_raw_public_key::<X25519Kem>(key.as_bytes())?,
        KemSecretKey::XWing(key) => derive_raw_public_key::<XWingKem>(key.as_bytes())?,
    };
    build_public_key(secret_key.kind(), &public_bytes)
}

/// Seal with HPKE Base mode, drawing encapsulation randomness only from `rng`.
/// `N` must equal the number of random bytes the KEM draws, otherwise the
/// exact-consumption check fails.
fn seal_with_rng<K: KemTrait, const N: usize>(
    pk_recip: &[u8],
    info: &Info,
    aad: &Aad,
    plaintext: &Plaintext,
    mut rng: BufferedCryptoRng<N>,
) -> Result<(Enc, Ciphertext)> {
    let pk_recip_hpke = K::PublicKey::from_bytes(pk_recip)
        .map_err(|_| build_crypto_operation_error("Invalid recipient public key"))?;

    let (enc, mut sender_ctx) = hpke::setup_sender_with_rng::<Aead, Kdf, K>(
        &OpModeS::Base,
        &pk_recip_hpke,
        info.as_bytes(),
        &mut rng,
    )
    .map_err(|_| build_crypto_operation_error("HPKE setup sender failed"))?;
    rng.ensure_consumed_exactly()?;

    let ciphertext = sender_ctx
        .seal(plaintext.as_bytes(), aad.as_bytes())
        .map_err(|_| build_crypto_operation_error("HPKE seal failed"))?;

    Ok((
        Enc::from(enc.to_bytes().to_vec()),
        Ciphertext::from(ciphertext),
    ))
}

/// Encrypts plaintext using HPKE Base mode.
/// Returns (enc: encapsulated key, 32 bytes for X25519 or 1120 bytes for X-Wing,
/// ciphertext with 16-byte tag).
pub fn seal_base(
    pk_recip: &KemPublicKey,
    info: &Info,
    aad: &Aad,
    plaintext: &Plaintext,
) -> Result<(Enc, Ciphertext)> {
    match pk_recip {
        KemPublicKey::X25519(key) => seal_with_rng::<X25519Kem, X25519_ENCAP_RNG_SIZE>(
            key.as_bytes(),
            info,
            aad,
            plaintext,
            hpke_sender_setup_rng()?,
        ),
        KemPublicKey::XWing(key) => seal_with_rng::<XWingKem, XWING_ENCAP_RNG_SIZE>(
            key.as_bytes(),
            info,
            aad,
            plaintext,
            hpke_sender_setup_rng()?,
        ),
    }
}

fn open_with<K: KemTrait>(
    sk_recip: &[u8],
    enc: &Enc,
    info: &Info,
    aad: &Aad,
    ciphertext: &Ciphertext,
) -> Result<Zeroizing<Plaintext>> {
    let sk_recip_hpke =
        K::PrivateKey::from_bytes(sk_recip).map_err(|_| invalid_secret_key_error())?;

    let enc_parsed = K::EncappedKey::from_bytes(enc.as_bytes())
        .map_err(|_| build_crypto_operation_error("Invalid encapsulated key"))?;

    let mut receiver_ctx = hpke::setup_receiver::<Aead, Kdf, K>(
        &OpModeR::Base,
        &sk_recip_hpke,
        &enc_parsed,
        info.as_bytes(),
    )
    .map_err(|_| build_crypto_operation_error("HPKE setup receiver failed"))?;

    let plaintext = receiver_ctx
        .open(ciphertext.as_bytes(), aad.as_bytes())
        .map_err(|_| {
            build_crypto_operation_error("HPKE open failed (wrong key/info/AAD or tampered data)")
        })?;

    Ok(Zeroizing::new(Plaintext::from(plaintext)))
}

/// Decrypts ciphertext using HPKE Base mode.
/// Returns plaintext wrapped in Zeroizing for secure memory clearing.
pub fn open_base(
    sk_recip: &KemSecretKey,
    enc: &Enc,
    info: &Info,
    aad: &Aad,
    ciphertext: &Ciphertext,
) -> Result<Zeroizing<Plaintext>> {
    match sk_recip {
        KemSecretKey::X25519(key) => {
            open_with::<X25519Kem>(key.as_bytes(), enc, info, aad, ciphertext)
        }
        KemSecretKey::XWing(key) => {
            open_with::<XWingKem>(key.as_bytes(), enc, info, aad, ciphertext)
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/internal/crypto_kem_rfc9180_kat_test.rs"]
mod crypto_kem_rfc9180_kat_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/crypto_kem_xwing_kat_test.rs"]
mod crypto_kem_xwing_kat_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/crypto_kem_identity_test.rs"]
mod crypto_kem_identity_test;

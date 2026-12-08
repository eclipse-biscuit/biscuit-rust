/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 * SPDX-License-Identifier: Apache-2.0
 */
//! cryptographic operations
//!
//! Biscuit tokens are based on a chain of Ed25519 signatures.
//! This provides the fundamental operation for offline delegation: from a message
//! and a valid signature, it is possible to add a new message and produce a valid
//! signature for the whole.
//!
//! The implementation is based on [ed25519_dalek](https://github.com/dalek-cryptography/ed25519-dalek).
#![allow(non_snake_case)]
mod ed25519;
mod p256;
mod p384;
mod traits;

use std::fmt;
use std::hash::Hash;
use std::str::FromStr;

use nom::Finish;
use rand_core::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::builder::Algorithm;

use super::error;

pub use self::traits::{Verify, Sign, SerializePublicKey, SerializePrivateKey};
/// returns the other valid form (low-s / high-s) of an ECDSA signature, if it is one
pub(crate) fn malleated_signature(signature: &Signature) -> Option<Signature> {
    self::p256::malleated_signature(signature).or_else(|| self::p384::malleated_signature(signature))
}

/// the private part of a signing key pair
#[derive(Debug, Clone, PartialEq)]
pub enum PrivateKey {
    Ed25519(ed25519::PrivateKey),
    P256(p256::PrivateKey),
    P384(p384::PrivateKey),
}

impl PrivateKey {
    /// Create a new ed25519 private key with the default OS RNG
    pub fn new() -> Self {
        Self::new_with_rng(Algorithm::Ed25519, &mut rand::rng())
    }

    /// Create a new private key with a chosen algorithm and the default OS RNG
    pub fn new_with_algorithm(algorithm: Algorithm) -> Self {
        Self::new_with_rng(algorithm, &mut rand::rng())
    }

    pub fn new_with_rng<T: Rng + CryptoRng + ?Sized>(algorithm: Algorithm, rng: &mut T) -> Self {
        match algorithm {
            Algorithm::Ed25519 => PrivateKey::Ed25519(ed25519::PrivateKey::new_with_rng(rng)),
            Algorithm::Secp256r1 => PrivateKey::P256(p256::PrivateKey::new_with_rng(rng)),
            Algorithm::Secp384r1 => PrivateKey::P384(p384::PrivateKey::new_with_rng(rng)),
        }
    }

    pub fn from(key: &PrivateKey) -> Self {
        match key {
            PrivateKey::Ed25519(key) => PrivateKey::Ed25519(key.clone()),
            PrivateKey::P256(key) => PrivateKey::P256(key.clone()),
            PrivateKey::P384(key) => PrivateKey::P384(key.clone()),
        }
    }

    pub fn sign(&self, data: &[u8]) -> Result<Signature, error::Format> {
        match self {
            PrivateKey::Ed25519(key) => key.sign(data),
            PrivateKey::P256(key) => key.sign(data),
            PrivateKey::P384(key) => key.sign(data),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_private_key_der_with_algorithm(
        bytes: &[u8],
        algorithm: Algorithm,
    ) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PrivateKey::Ed25519(ed25519::PrivateKey::from_private_key_der(
                bytes,
            )?)),
            Algorithm::Secp256r1 => Ok(PrivateKey::P256(p256::PrivateKey::from_private_key_der(bytes)?)),
            Algorithm::Secp384r1 => Ok(PrivateKey::P384(p384::PrivateKey::from_private_key_der(bytes)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_private_key_der(bytes: &[u8]) -> Result<Self, error::Format> {
        parse_any_algorithm(bytes, Self::from_private_key_der_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn from_private_key_pem_with_algorithm(
        str: &str,
        algorithm: Algorithm,
    ) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PrivateKey::Ed25519(ed25519::PrivateKey::from_private_key_pem(
                str,
            )?)),
            Algorithm::Secp256r1 => Ok(PrivateKey::P256(p256::PrivateKey::from_private_key_pem(str)?)),
            Algorithm::Secp384r1 => Ok(PrivateKey::P384(p384::PrivateKey::from_private_key_pem(str)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_private_key_pem(str: &str) -> Result<Self, error::Format> {
        parse_any_algorithm(str, Self::from_private_key_pem_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn to_private_key_der(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, error::Format> {
        match self {
            PrivateKey::Ed25519(key) => key.to_private_key_der(),
            PrivateKey::P256(key) => key.to_private_key_der(),
            PrivateKey::P384(key) => key.to_private_key_der(),
        }
    }

    #[cfg(feature = "pem")]
    pub fn to_private_key_pem(&self) -> Result<zeroize::Zeroizing<String>, error::Format> {
        match self {
            PrivateKey::Ed25519(key) => key.to_private_key_pem(),
            PrivateKey::P256(key) => key.to_private_key_pem(),
            PrivateKey::P384(key) => key.to_private_key_pem(),
        }
    }

    pub fn public(&self) -> PublicKey {
        match self {
            PrivateKey::Ed25519(key) => PublicKey::Ed25519(key.public()),
            PrivateKey::P256(key) => PublicKey::P256(key.public()),
            PrivateKey::P384(key) => PublicKey::P384(key.public()),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            PrivateKey::Ed25519(_) => Algorithm::Ed25519,
            PrivateKey::P256(_) => Algorithm::Secp256r1,
            PrivateKey::P384(_) => Algorithm::Secp384r1,
        }
    }

    /// serializes to a byte array
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        match self {
            PrivateKey::Ed25519(key) => zeroize::Zeroizing::new(key.to_bytes()),
            PrivateKey::P256(key) => key.to_bytes(),
            PrivateKey::P384(key) => key.to_bytes(),
        }
    }

    /// serializes to an hex-encoded string
    pub fn to_bytes_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// serializes to an hex-encoded string, prefixed with the key algorithm
    pub fn to_prefixed_string(&self) -> String {
        let algorithm = match self.algorithm() {
            Algorithm::Ed25519 => "ed25519-private",
            Algorithm::Secp256r1 => "secp256r1-private",
            Algorithm::Secp384r1 => "secp384r1-private",
        };
        format!("{algorithm}/{}", self.to_bytes_hex())
    }

    /// deserializes from a byte array
    pub fn from_bytes(bytes: &[u8], algorithm: Algorithm) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PrivateKey::Ed25519(ed25519::PrivateKey::from_bytes(bytes)?)),
            Algorithm::Secp256r1 => Ok(PrivateKey::P256(p256::PrivateKey::from_bytes(bytes)?)),
            Algorithm::Secp384r1 => Ok(PrivateKey::P384(p384::PrivateKey::from_bytes(bytes)?)),
        }
    }

    /// deserializes from an hex-encoded string
    pub fn from_bytes_hex(str: &str, algorithm: Algorithm) -> Result<Self, error::Format> {
        let bytes = hex::decode(str).map_err(|e| error::Format::InvalidKey(e.to_string()))?;
        Self::from_bytes(&bytes, algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn from_der_with_algorithm(
        bytes: &[u8],
        algorithm: Algorithm,
    ) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PrivateKey::Ed25519(ed25519::PrivateKey::from_der(bytes)?)),
            Algorithm::Secp256r1 => Ok(PrivateKey::P256(p256::PrivateKey::from_der(bytes)?)),
            Algorithm::Secp384r1 => Ok(PrivateKey::P384(p384::PrivateKey::from_der(bytes)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_der(bytes: &[u8]) -> Result<Self, error::Format> {
        parse_any_algorithm(bytes, Self::from_der_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn from_pem_with_algorithm(str: &str, algorithm: Algorithm) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PrivateKey::Ed25519(ed25519::PrivateKey::from_pem(str)?)),
            Algorithm::Secp256r1 => Ok(PrivateKey::P256(p256::PrivateKey::from_pem(str)?)),
            Algorithm::Secp384r1 => Ok(PrivateKey::P384(p384::PrivateKey::from_pem(str)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_pem(str: &str) -> Result<Self, error::Format> {
        parse_any_algorithm(str, Self::from_pem_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn to_der(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, error::Format> {
        match self {
            PrivateKey::Ed25519(key) => key.to_der(),
            PrivateKey::P256(key) => key.to_der(),
            PrivateKey::P384(key) => key.to_der(),
        }
    }

    #[cfg(feature = "pem")]
    pub fn to_pem(&self) -> Result<zeroize::Zeroizing<String>, error::Format> {
        match self {
            PrivateKey::Ed25519(key) => key.to_pem(),
            PrivateKey::P256(key) => key.to_pem(),
            PrivateKey::P384(key) => key.to_pem(),
        }
    }
}

impl Default for PrivateKey {
    fn default() -> Self {
        Self::new()
    }
}

impl FromStr for PrivateKey {
    type Err = error::Format;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once('/') {
            Some(("ed25519-private", bytes)) => Self::from_bytes_hex(bytes, Algorithm::Ed25519),
            Some(("secp256r1-private", bytes)) => Self::from_bytes_hex(bytes, Algorithm::Secp256r1),
            Some(("secp384r1-private", bytes)) => Self::from_bytes_hex(bytes, Algorithm::Secp384r1),
            Some((alg, _)) => Err(error::Format::InvalidKey(format!(
                "Unsupported key algorithm {alg}"
            ))),
            None => Err(error::Format::InvalidKey(
                "Missing key algorithm".to_string(),
            )),
        }
    }
}

impl Sign for PrivateKey {
    type PublicKey = PublicKey;

    fn sign(&self, data: &[u8]) -> Result<Signature, error::Format> {
        self.sign(data)
    }

    fn public(&self) -> Self::PublicKey {
        self.public()
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            PrivateKey::Ed25519(_) => Algorithm::Ed25519,
            PrivateKey::P256(_) => Algorithm::Secp256r1,
            PrivateKey::P384(_) => Algorithm::Secp384r1,
        }
    }
}

impl SerializePrivateKey for PrivateKey {
    fn new_with_rng<R: Rng + CryptoRng + ?Sized>(algorithm: Algorithm, rng: &mut R) -> Self {
        Self::new_with_rng(algorithm, rng)
    }

    fn from_bytes_and_algorithm(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, error::Format> {
        Self::from_bytes(bytes, algorithm)
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.to_bytes()
    }
}

/// the public part of a signing key pair
#[derive(Debug, Clone, Copy, PartialEq, Hash, Eq)]
pub enum PublicKey {
    Ed25519(ed25519::PublicKey),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
}

impl PublicKey {
    /// serializes to a byte array
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::Ed25519(key) => key.to_bytes().into(),
            PublicKey::P256(key) => key.to_bytes(),
            PublicKey::P384(key) => key.to_bytes(),
        }
    }

    /// serializes to an hex-encoded string
    pub fn to_bytes_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// deserializes from a byte array
    pub fn from_bytes(bytes: &[u8], algorithm: Algorithm) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PublicKey::Ed25519(ed25519::PublicKey::from_bytes(bytes)?)),
            Algorithm::Secp256r1 => Ok(PublicKey::P256(p256::PublicKey::from_bytes(bytes)?)),
            Algorithm::Secp384r1 => Ok(PublicKey::P384(p384::PublicKey::from_bytes(bytes)?)),
        }
    }

    /// deserializes from an hex-encoded string
    pub fn from_bytes_hex(str: &str, algorithm: Algorithm) -> Result<Self, error::Format> {
        let bytes = hex::decode(str).map_err(|e| error::Format::InvalidKey(e.to_string()))?;
        Self::from_bytes(&bytes, algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn from_der_with_algorithm(
        bytes: &[u8],
        algorithm: Algorithm,
    ) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PublicKey::Ed25519(ed25519::PublicKey::from_der(bytes)?)),
            Algorithm::Secp256r1 => Ok(PublicKey::P256(p256::PublicKey::from_der(bytes)?)),
            Algorithm::Secp384r1 => Ok(PublicKey::P384(p384::PublicKey::from_der(bytes)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_der(bytes: &[u8]) -> Result<Self, error::Format> {
        parse_any_algorithm(bytes, Self::from_der_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn from_pem_with_algorithm(str: &str, algorithm: Algorithm) -> Result<Self, error::Format> {
        match algorithm {
            Algorithm::Ed25519 => Ok(PublicKey::Ed25519(ed25519::PublicKey::from_pem(str)?)),
            Algorithm::Secp256r1 => Ok(PublicKey::P256(p256::PublicKey::from_pem(str)?)),
            Algorithm::Secp384r1 => Ok(PublicKey::P384(p384::PublicKey::from_pem(str)?)),
        }
    }

    #[cfg(feature = "pem")]
    pub fn from_pem(str: &str) -> Result<Self, error::Format> {
        parse_any_algorithm(str, Self::from_pem_with_algorithm)
    }

    #[cfg(feature = "pem")]
    pub fn to_der(&self) -> Result<Vec<u8>, error::Format> {
        match self {
            PublicKey::Ed25519(key) => key.to_der(),
            PublicKey::P256(key) => key.to_der(),
            PublicKey::P384(key) => key.to_der(),
        }
    }

    #[cfg(feature = "pem")]
    pub fn to_pem(&self) -> Result<String, error::Format> {
        match self {
            PublicKey::Ed25519(key) => key.to_pem(),
            PublicKey::P256(key) => key.to_pem(),
            PublicKey::P384(key) => key.to_pem(),
        }
    }

    pub fn verify_signature(
        &self,
        data: &[u8],
        signature: &Signature,
    ) -> Result<(), error::Format> {
        match self {
            PublicKey::Ed25519(key) => key.verify_signature(data, signature),
            PublicKey::P256(key) => key.verify_signature(data, signature),
            PublicKey::P384(key) => key.verify_signature(data, signature),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            PublicKey::Ed25519(_) => Algorithm::Ed25519,
            PublicKey::P256(_) => Algorithm::Secp256r1,
            PublicKey::P384(_) => Algorithm::Secp384r1,
        }
    }

    pub fn algorithm_string(&self) -> &str {
        match self {
            PublicKey::Ed25519(_) => "ed25519",
            PublicKey::P256(_) => "secp256r1",
            PublicKey::P384(_) => "secp384r1",
        }
    }

    pub(crate) fn write(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PublicKey::Ed25519(key) => key.write(f),
            PublicKey::P256(key) => key.write(f),
            PublicKey::P384(key) => key.write(f),
        }
    }

    pub fn print(&self) -> String {
        match self {
            PublicKey::Ed25519(key) => key.print(),
            PublicKey::P256(key) => key.print(),
            PublicKey::P384(key) => key.print(),
        }
    }
}

pub fn print<K: SerializePublicKey>(k: &K) -> String {
    let bytes = hex::encode(k.to_bytes());
    match k.algorithm() {
        Algorithm::Ed25519 => format!("ed25519/{bytes}"),
        Algorithm::Secp256r1 => format!("secp256r1/{bytes}"),
        Algorithm::Secp384r1 => format!("secp384r1/{bytes}"),
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f)
    }
}

impl Verify for PublicKey {
    fn verify_signature(
        &self,
        data: &[u8],
        signature: &Signature,
    ) -> Result<(), error::Format> {
        self.verify_signature(data, signature)
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            PublicKey::Ed25519(_) => Algorithm::Ed25519,
            PublicKey::P256(_) => Algorithm::Secp256r1,
            PublicKey::P384(_) => Algorithm::Secp384r1,
        }
    }
}

impl SerializePublicKey for PublicKey {
    fn from_bytes_and_algorithm(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, error::Format> {
        Self::from_bytes(bytes, algorithm)
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

#[derive(Clone, Debug)]
pub struct Signature(pub(crate) Vec<u8>);

impl Signature {
    pub fn from_bytes(data: &[u8]) -> Result<Self, error::Format> {
        Ok(Signature(data.to_owned()))
    }

    pub(crate) fn from_vec(data: Vec<u8>) -> Self {
        Signature(data)
    }

    pub fn to_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl FromStr for PublicKey {
    type Err = error::Format;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (_, public_key) = biscuit_parser::parser::public_key(s)
            .finish()
            .map_err(|e| error::Format::InvalidKey(e.to_string()))?;
        PublicKey::from_bytes(
            &public_key.key,
            match public_key.algorithm {
                biscuit_parser::builder::Algorithm::Ed25519 => Algorithm::Ed25519,
                biscuit_parser::builder::Algorithm::Secp256r1 => Algorithm::Secp256r1,
                biscuit_parser::builder::Algorithm::Secp384r1 => Algorithm::Secp384r1,
            },
        )
    }
}

#[derive(Clone, Debug)]
pub struct Block<NK = PublicKey, EK = PublicKey> {
    pub(crate) data: Vec<u8>,
    pub(crate) next_key: NK,
    pub signature: Signature,
    pub external_signature: Option<ExternalSignature<EK>>,
    pub version: u32,
}

#[derive(Clone, Debug)]
pub struct ExternalSignature<EK = PublicKey> {
    pub(crate) public_key: EK,
    pub(crate) signature: Signature,
}

#[derive(Clone, Debug)]
pub enum Proof<PK = PrivateKey> {
    Secret(PK),
    Seal(Signature),
}

pub fn sign_authority_block<RK: Sign, NK: Verify + SerializePublicKey>(
    key: &RK,
    next_key: &NK,
    message: &[u8],
    version: u32,
) -> Result<Signature, error::Token> {
    let to_sign = match version {
        0 => generate_authority_block_signature_payload_v0(message, next_key),
        1 => generate_authority_block_signature_payload_v1(message, next_key, version),
        _ => {
            return Err(error::Format::DeserializationError(format!(
                "unsupported block version: {version}"
            ))
            .into())
        }
    };

    let signature = key.sign(&to_sign)?;

    Ok(Signature(signature.to_bytes().to_vec()))
}

pub fn sign_block<AK: Sign, NK: Verify + SerializePublicKey, EK: SerializePublicKey>(
    key: &AK,
    next_key: &NK,
    message: &[u8],
    external_signature: Option<&ExternalSignature<EK>>,
    previous_signature: &Signature,
    version: u32,
) -> Result<Signature, error::Token> {
    let to_sign = match version {
        0 => generate_block_signature_payload_v0(message, next_key, external_signature),
        1 => generate_block_signature_payload_v1(
            message,
            next_key,
            external_signature,
            previous_signature,
            version,
        ),
        _ => {
            return Err(error::Format::DeserializationError(format!(
                "unsupported block version: {version}"
            ))
            .into())
        }
    };

    Ok(key.sign(&to_sign)?)
}

pub fn verify_authority_block_signature<RK: Verify, NK: Verify + SerializePublicKey, EK: Verify + SerializePublicKey>(
    block: &Block<NK, EK>,
    public_key: &RK,
) -> Result<(), error::Format> {
    let to_verify = match block.version {
        0 => generate_block_signature_payload_v0(
            &block.data,
            &block.next_key,
            block.external_signature.as_ref(),
        ),
        1 => generate_authority_block_signature_payload_v1(
            &block.data,
            &block.next_key,
            block.version,
        ),
        _ => {
            return Err(error::Format::DeserializationError(format!(
                "unsupported block version: {}",
                block.version
            )))
        }
    };

    public_key.verify_signature(&to_verify, &block.signature)
}

pub fn verify_block_signature<AK: Verify + SerializePublicKey, NK: Verify + SerializePublicKey, EK: Verify + SerializePublicKey>(
    block: &Block<NK, EK>,
    public_key: &AK,
    previous_signature: &Signature,
) -> Result<(), error::Format> {
    let to_verify = match block.version {
        0 => generate_block_signature_payload_v0(
            &block.data,
            &block.next_key,
            block.external_signature.as_ref(),
        ),
        1 => generate_block_signature_payload_v1(
            &block.data,
            &block.next_key,
            block.external_signature.as_ref(),
            previous_signature,
            block.version,
        ),
        _ => {
            return Err(error::Format::DeserializationError(format!(
                "unsupported block version: {}",
                block.version
            )))
        }
    };

    public_key.verify_signature(&to_verify, &block.signature)?;

    if let Some(external_signature) = block.external_signature.as_ref() {
        verify_external_signature(
            &block.data,
            previous_signature,
            external_signature,
            block.version,
        )?;
    }

    Ok(())
}

pub fn verify_external_signature<EK: Verify>(
    payload: &[u8],
    previous_signature: &Signature,
    external_signature: &ExternalSignature<EK>,
    version: u32,
) -> Result<(), error::Format> {
    let to_verify =
        generate_external_signature_payload_v1(payload, previous_signature.to_bytes(), version);

    external_signature
        .public_key
        .verify_signature(&to_verify, &external_signature.signature)
}

pub(crate) fn generate_authority_block_signature_payload_v0<NK: Verify + SerializePublicKey>(
    payload: &[u8],
    next_key: &NK,
) -> Vec<u8> {
    let mut to_verify = payload.to_vec();

    to_verify.extend(&(next_key.algorithm() as i32).to_le_bytes());
    to_verify.extend(next_key.to_bytes());
    to_verify
}

pub(crate) fn generate_block_signature_payload_v0<NK: Verify + SerializePublicKey, EK: SerializePublicKey>(
    payload: &[u8],
    next_key: &NK,
    external_signature: Option<&ExternalSignature<EK>>,
) -> Vec<u8> {
    let mut to_verify = payload.to_vec();

    if let Some(signature) = external_signature.as_ref() {
        to_verify.extend_from_slice(signature.signature.to_bytes());
    }
    to_verify.extend(&(next_key.algorithm() as i32).to_le_bytes());
    to_verify.extend(next_key.to_bytes());
    to_verify
}

pub(crate) fn generate_authority_block_signature_payload_v1<NK: Verify + SerializePublicKey>(
    payload: &[u8],
    next_key: &NK,
    version: u32,
) -> Vec<u8> {
    let mut to_verify = b"\0BLOCK\0\0VERSION\0".to_vec();
    to_verify.extend(version.to_le_bytes());

    to_verify.extend(b"\0PAYLOAD\0");
    to_verify.extend(payload);

    to_verify.extend(b"\0ALGORITHM\0");
    to_verify.extend(&(next_key.algorithm() as i32).to_le_bytes());

    to_verify.extend(b"\0NEXTKEY\0");
    to_verify.extend(&next_key.to_bytes());

    to_verify
}

pub(crate) fn generate_block_signature_payload_v1<NK: Verify + SerializePublicKey, EK: SerializePublicKey>(
    payload: &[u8],
    next_key: &NK,
    external_signature: Option<&ExternalSignature<EK>>,
    previous_signature: &Signature,
    version: u32,
) -> Vec<u8> {
    let mut to_verify = b"\0BLOCK\0\0VERSION\0".to_vec();
    to_verify.extend(version.to_le_bytes());

    to_verify.extend(b"\0PAYLOAD\0");
    to_verify.extend(payload);

    to_verify.extend(b"\0ALGORITHM\0");
    to_verify.extend(&(next_key.algorithm() as i32).to_le_bytes());

    to_verify.extend(b"\0NEXTKEY\0");
    to_verify.extend(&next_key.to_bytes());

    to_verify.extend(b"\0PREVSIG\0");
    to_verify.extend(previous_signature.to_bytes());

    if let Some(signature) = external_signature.as_ref() {
        to_verify.extend(b"\0EXTERNALSIG\0");
        to_verify.extend_from_slice(signature.signature.to_bytes());
    }

    to_verify
}

pub(crate) fn generate_external_signature_payload_v1(
    payload: &[u8],
    previous_signature: &[u8],
    version: u32,
) -> Vec<u8> {
    let mut to_verify = b"\0EXTERNAL\0\0VERSION\0".to_vec();
    to_verify.extend(version.to_le_bytes());

    to_verify.extend(b"\0PAYLOAD\0");
    to_verify.extend(payload);

    to_verify.extend(b"\0PREVSIG\0");
    to_verify.extend(previous_signature);
    to_verify
}

pub(crate) fn generate_seal_signature_payload_v0<NK: Verify + SerializePublicKey, EK>(block: &Block<NK, EK>) -> Vec<u8> {
    let mut to_verify = block.data.to_vec();
    to_verify.extend(&(block.next_key.algorithm() as i32).to_le_bytes());
    to_verify.extend(&block.next_key.to_bytes());
    to_verify.extend(block.signature.to_bytes());
    to_verify
}

impl<PK: Clone> Proof<PK> {
    pub fn private_key(&self) -> Result<PK, error::Token> {
        match &self {
            Proof::Seal(_) => Err(error::Token::AlreadySealed),
            Proof::Secret(private) => Ok(private.clone()),
        }
    }

    pub fn is_sealed(&self) -> bool {
        match &self {
            Proof::Seal(_) => true,
            Proof::Secret(_) => false,
        }
    }
}

fn parse_any_algorithm<I: Copy, O>(
    i: I,
    parse: fn(i: I, alg: Algorithm) -> Result<O, error::Format>,
) -> Result<O, error::Format> {
    for algorithm in Algorithm::values() {
        let res = parse(i, *algorithm);
        if res.is_ok() {
            return res;
        }
    }

    Err(error::Format::InvalidKey(
        "The key could not be parsed with any algorithm".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_from_string() {
        let ed_root = PrivateKey::new_with_algorithm(Algorithm::Ed25519);
        assert_eq!(
            ed_root.public(),
            ed_root.public().to_string().parse().unwrap()
        );
        assert_eq!(
            ed_root.to_bytes(),
            ed_root
                .to_prefixed_string()
                .parse::<PrivateKey>()
                .unwrap()
                .to_bytes()
        );
        let p256_root = PrivateKey::new_with_algorithm(Algorithm::Secp256r1);
        assert_eq!(
            p256_root.public(),
            p256_root.public().to_string().parse().unwrap()
        );
        assert_eq!(
            p256_root.to_bytes(),
            p256_root
                .to_prefixed_string()
                .parse::<PrivateKey>()
                .unwrap()
                .to_bytes()
        );
        let p384_root = PrivateKey::new_with_algorithm(Algorithm::Secp384r1);
        assert_eq!(
            p384_root.public(),
            p384_root.public().to_string().parse().unwrap()
        );
        assert!(p384_root.public().to_string().starts_with("secp384r1/"));
        assert_eq!(
            p384_root.to_bytes(),
            p384_root
                .to_prefixed_string()
                .parse::<PrivateKey>()
                .unwrap()
                .to_bytes()
        );
        assert!(p384_root
            .to_prefixed_string()
            .starts_with("secp384r1-private/"));
    }

    #[test]
    fn p384_sign_verify() {
        let p384_priv = PrivateKey::new_with_algorithm(Algorithm::Secp384r1);
        assert_eq!(p384_priv.algorithm(), Algorithm::Secp384r1);
        assert_eq!(p384_priv.to_bytes().len(), 48);
        let p384_pub = p384_priv.public();
        assert_eq!(p384_pub.algorithm(), Algorithm::Secp384r1);
        assert_eq!(p384_pub.to_bytes().len(), 49);

        let signature = p384_priv.sign(b"hello").unwrap();
        p384_pub.verify_signature(b"hello", &signature).unwrap();
        p384_pub.verify_signature(b"hellp", &signature).unwrap_err();

        // the malleated form must be found for revocation ids
        let other = malleated_signature(&signature).unwrap();
        p384_pub.verify_signature(b"hello", &other).unwrap();

        // keys and signatures must not be accepted across curves
        let p256_priv = PrivateKey::new_with_algorithm(Algorithm::Secp256r1);
        p256_priv
            .public()
            .verify_signature(b"hello", &signature)
            .unwrap_err();
        PublicKey::from_bytes(&p384_pub.to_bytes(), Algorithm::Secp256r1).unwrap_err();
        PublicKey::from_bytes(&p256_priv.public().to_bytes(), Algorithm::Secp384r1).unwrap_err();
        PrivateKey::from_bytes(&p256_priv.to_bytes(), Algorithm::Secp384r1).unwrap_err();
    }

    #[test]
    fn parsing_ed25519() {
        let private_ed = PrivateKey::from_bytes_hex(
            "bf6065d753c4a2c679dcd28828ac625c6c713efee2d4dd4b9c9ff3c9a2b2f966",
            Algorithm::Ed25519,
        )
        .unwrap();

        assert_eq!(
            private_ed.to_prefixed_string(),
            "ed25519-private/bf6065d753c4a2c679dcd28828ac625c6c713efee2d4dd4b9c9ff3c9a2b2f966"
                .to_string()
        );

        let public_ed = PublicKey::from_bytes_hex(
            "eb396fa7a681c614fefc5bd8d1fa0383f30a8c562a99d8e8a830286e844be074",
            Algorithm::Ed25519,
        )
        .unwrap();

        assert_eq!(
            public_ed.to_string(),
            "ed25519/eb396fa7a681c614fefc5bd8d1fa0383f30a8c562a99d8e8a830286e844be074".to_string()
        );
    }

    #[test]
    fn parsing_secp256r1() {
        let private_p256 = PrivateKey::from_bytes_hex(
            "4e85237ab258ca7d53051073dd6c1e501ea4699f2fed6b0f5d399dc2a5f7d38f",
            Algorithm::Secp256r1,
        )
        .unwrap();

        assert_eq!(
            private_p256.to_prefixed_string(),
            "secp256r1-private/4e85237ab258ca7d53051073dd6c1e501ea4699f2fed6b0f5d399dc2a5f7d38f"
                .to_string()
        );

        let public_p256 = PublicKey::from_bytes_hex(
            "03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29",
            Algorithm::Secp256r1,
        )
        .unwrap();

        assert_eq!(
            public_p256.to_string(),
            "secp256r1/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
                .to_string()
        );

        assert_eq!(
            public_p256,
            "secp256r1/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
                .parse()
                .unwrap()
        );
    }
    #[test]
    fn parsing_errors() {
        "xx/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
            .parse::<PublicKey>()
            .unwrap_err();
        "03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
            .parse::<PublicKey>()
            .unwrap_err();

        "xx/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
            .parse::<PrivateKey>()
            .unwrap_err();
        "03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
            .parse::<PrivateKey>()
            .unwrap_err();
    }

    #[cfg(feature = "pem")]
    #[test]
    fn ed25519_der() {
        let ed25519_priv = PrivateKey::new_with_algorithm(Algorithm::Ed25519);
        let der_kp = ed25519_priv.to_private_key_der().unwrap();

        let deser =
            PrivateKey::from_private_key_der_with_algorithm(&der_kp, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_priv, deser);
        let deser = PrivateKey::from_private_key_der(&der_kp).unwrap();
        assert_eq!(ed25519_priv, deser);

        let der_priv = ed25519_priv.to_der().unwrap();
        let deser_priv =
            PrivateKey::from_der_with_algorithm(&der_priv, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_priv, deser_priv);
        let deser_priv = PrivateKey::from_der(&der_priv).unwrap();
        assert_eq!(ed25519_priv, deser_priv);

        let ed25519_pub = ed25519_priv.public();
        let der_pub = ed25519_pub.to_der().unwrap();
        let deser_pub = PublicKey::from_der_with_algorithm(&der_pub, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_pub, deser_pub);
        let deser_pub = PublicKey::from_der(&der_pub).unwrap();
        assert_eq!(ed25519_pub, deser_pub);
    }

    #[cfg(feature = "pem")]
    #[test]
    fn ed25519_pem() {
        let ed25519_priv = PrivateKey::new_with_algorithm(Algorithm::Ed25519);
        let pem_kp = ed25519_priv.to_private_key_pem().unwrap();
        let deser =
            PrivateKey::from_private_key_pem_with_algorithm(&pem_kp, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_priv, deser);
        let deser = PrivateKey::from_private_key_pem(&pem_kp).unwrap();
        assert_eq!(ed25519_priv, deser);

        let pem_priv = ed25519_priv.to_pem().unwrap();
        let deser_priv =
            PrivateKey::from_pem_with_algorithm(&pem_priv, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_priv, deser_priv);
        let deser_priv = PrivateKey::from_pem(&pem_priv).unwrap();
        assert_eq!(ed25519_priv, deser_priv);

        let ed25519_pub = ed25519_priv.public();
        let pem_pub = ed25519_pub.to_pem().unwrap();
        let deser_pub = PublicKey::from_pem_with_algorithm(&pem_pub, Algorithm::Ed25519).unwrap();
        assert_eq!(ed25519_pub, deser_pub);
        let deser_pub = PublicKey::from_pem(&pem_pub).unwrap();
        assert_eq!(ed25519_pub, deser_pub);
    }

    #[cfg(feature = "pem")]
    #[test]
    fn p256_der() {
        let p256_priv = PrivateKey::new_with_algorithm(Algorithm::Secp256r1);
        let der_kp = p256_priv.to_private_key_der().unwrap();
        let deser =
            PrivateKey::from_private_key_der_with_algorithm(&der_kp, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_priv, deser);
        let deser = PrivateKey::from_private_key_der(&der_kp).unwrap();
        assert_eq!(p256_priv, deser);

        let der_priv = p256_priv.to_der().unwrap();
        let deser_priv =
            PrivateKey::from_der_with_algorithm(&der_priv, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_priv, deser_priv);
        let deser_priv = PrivateKey::from_der(&der_priv).unwrap();
        assert_eq!(p256_priv, deser_priv);

        let p256_pub = p256_priv.public();
        let der_pub = p256_pub.to_der().unwrap();
        let deser_pub = PublicKey::from_der_with_algorithm(&der_pub, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_pub, deser_pub);
        let deser_pub = PublicKey::from_der(&der_pub).unwrap();
        assert_eq!(p256_pub, deser_pub);
    }

    #[cfg(feature = "pem")]
    #[test]
    fn p256_pem() {
        let p256_priv = PrivateKey::new_with_algorithm(Algorithm::Secp256r1);
        let pem_kp = p256_priv.to_private_key_pem().unwrap();
        let deser =
            PrivateKey::from_private_key_pem_with_algorithm(&pem_kp, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_priv, deser);
        let deser = PrivateKey::from_private_key_pem(&pem_kp).unwrap();
        assert_eq!(p256_priv, deser);

        let pem_priv = p256_priv.to_pem().unwrap();
        let deser_priv =
            PrivateKey::from_pem_with_algorithm(&pem_priv, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_priv, deser_priv);
        let deser_priv = PrivateKey::from_pem(&pem_priv).unwrap();
        assert_eq!(p256_priv, deser_priv);

        let p256_pub = p256_priv.public();
        let pem_pub = p256_pub.to_pem().unwrap();
        let deser_pub = PublicKey::from_pem_with_algorithm(&pem_pub, Algorithm::Secp256r1).unwrap();
        assert_eq!(p256_pub, deser_pub);
        let deser_pub = PublicKey::from_pem(&pem_pub).unwrap();
        assert_eq!(p256_pub, deser_pub);
    }

    #[cfg(feature = "pem")]
    #[test]
    fn p384_der() {
        let p384_priv = PrivateKey::new_with_algorithm(Algorithm::Secp384r1);
        let der_kp = p384_priv.to_private_key_der().unwrap();
        let deser =
            PrivateKey::from_private_key_der_with_algorithm(&der_kp, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_priv, deser);
        let deser = PrivateKey::from_private_key_der(&der_kp).unwrap();
        assert_eq!(p384_priv, deser);

        let der_priv = p384_priv.to_der().unwrap();
        let deser_priv =
            PrivateKey::from_der_with_algorithm(&der_priv, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_priv, deser_priv);
        let deser_priv = PrivateKey::from_der(&der_priv).unwrap();
        assert_eq!(p384_priv, deser_priv);

        let p384_pub = p384_priv.public();
        let der_pub = p384_pub.to_der().unwrap();
        let deser_pub = PublicKey::from_der_with_algorithm(&der_pub, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_pub, deser_pub);
        let deser_pub = PublicKey::from_der(&der_pub).unwrap();
        assert_eq!(p384_pub, deser_pub);
    }

    #[cfg(feature = "pem")]
    #[test]
    fn p384_pem() {
        let p384_priv = PrivateKey::new_with_algorithm(Algorithm::Secp384r1);
        let pem_kp = p384_priv.to_private_key_pem().unwrap();
        let deser =
            PrivateKey::from_private_key_pem_with_algorithm(&pem_kp, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_priv, deser);
        let deser = PrivateKey::from_private_key_pem(&pem_kp).unwrap();
        assert_eq!(p384_priv, deser);

        let pem_priv = p384_priv.to_pem().unwrap();
        let deser_priv =
            PrivateKey::from_pem_with_algorithm(&pem_priv, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_priv, deser_priv);
        let deser_priv = PrivateKey::from_pem(&pem_priv).unwrap();
        assert_eq!(p384_priv, deser_priv);

        let p384_pub = p384_priv.public();
        let pem_pub = p384_pub.to_pem().unwrap();
        let deser_pub = PublicKey::from_pem_with_algorithm(&pem_pub, Algorithm::Secp384r1).unwrap();
        assert_eq!(p384_pub, deser_pub);
        let deser_pub = PublicKey::from_pem(&pem_pub).unwrap();
        assert_eq!(p384_pub, deser_pub);
    }
}

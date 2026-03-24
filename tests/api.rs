// SPDX-License-Identifier: CC0-1.0

#![allow(dead_code)]
#![allow(unused_imports)]

#[cfg(feature = "silent_payments")]
use secp256k1::silent_payments;
use secp256k1::{
    ecdh, ecdsa, ellswift, schnorr, Keypair, Message, NonZeroScalar, Parity, PublicKey, Scalar,
    SecretKey, XOnlyPublicKey,
};

/// A struct that includes all public non-error enums.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
struct Enums {
    a: Parity,
    b: ellswift::Party,
    #[cfg(feature = "recovery")]
    c: ecdsa::RecoveryId,
}

/// A struct that includes all "public" (i.e. not secret key material) structures.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Copy, Clone)]
struct PublicStructs {
    a: Message,
    b: PublicKey,
    c: XOnlyPublicKey,
    d: ecdsa::Signature,
    e: ecdsa::SerializedSignature,
    #[cfg(feature = "recovery")]
    f: ecdsa::RecoverableSignature,
    g: ellswift::ElligatorSwift,
    h: Scalar,
    i: schnorr::Signature,
    j: NonZeroScalar,
    #[cfg(feature = "silent_payments")]
    k: silent_payments::sender::Recipient,
    #[cfg(feature = "silent_payments")]
    l: silent_payments::recipient::Label,
    #[cfg(feature = "silent_payments")]
    m: silent_payments::recipient::PrevoutsSummary,
    #[cfg(feature = "silent_payments")]
    n: silent_payments::recipient::FoundOutput,
}

/// A struct that includes all public error types.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Errors {
    #[cfg(feature = "silent_payments")]
    a: silent_payments::sender::CreateOutputError,
    #[cfg(feature = "silent_payments")]
    b: silent_payments::recipient::LabelCreateError,
    #[cfg(feature = "silent_payments")]
    c: silent_payments::recipient::LabelParseError,
    #[cfg(feature = "silent_payments")]
    d: silent_payments::recipient::LabeledSpendPubkeyCreateError,
    #[cfg(feature = "silent_payments")]
    e: silent_payments::recipient::PrevoutsSummaryError,
    #[cfg(feature = "silent_payments")]
    f: silent_payments::recipient::ScanError,
}

/// A struct that includes all "secret" structures.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
struct SecretStructs {
    a: SecretKey,
    b: ecdh::SharedSecret,
    c: Keypair,
    d: ellswift::SharedSecret,
}

macro_rules! bytes_rtt_test {
    ($name: ident, $ty:ty) => {
        fn $name(obj: &$ty) {
            let x = obj.to_byte_array();
            let y = <$ty>::from_byte_array(x);
            assert_eq!(*obj, y);
        }
    };
}

// Message is special because its to/from methods havve the name "digest" in them
// PublicKey is special because it has two serialization forms with different names (but maybe I should rename them?)
// ecdsa::Signature and SerializedSignature and RecoverableSignature are variable-length
// Scalar has to_be_bytes and to_le_bytes (and corresponding froms)
bytes_rtt_test!(rtt_i, schnorr::Signature);
bytes_rtt_test!(rtt_g, ellswift::ElligatorSwift);

fn rtt_c(obj: &XOnlyPublicKey) {
    let x = obj.to_byte_array();
    let y = XOnlyPublicKey::from_byte_array(x).unwrap();
    assert_eq!(*obj, y);
}

macro_rules! secret_bytes_rtt_test {
    ($name: ident, $ty:ty) => {
        fn $name(obj: &$ty) {
            let x = obj.to_secret_bytes();
            let _ = obj.as_secret_bytes();
            let _ = <$ty>::from_secret_bytes(x);
            obj.clone().non_secure_erase();
        }
    };
}
secret_bytes_rtt_test!(secret_rtt_a, SecretKey);
secret_bytes_rtt_test!(secret_rtt_d, ellswift::SharedSecret);
secret_bytes_rtt_test!(secret_rtt_b, ecdh::SharedSecret);

// Keypair has no as_secret_bytes(), so it needs a separate API check.
// Reconstructing from secret bytes derives the public key again.
fn secret_rtt_c(obj: &Keypair) {
    let bytes = obj.to_secret_bytes();
    let roundtripped = Keypair::from_secret_bytes(bytes).unwrap();
    assert_eq!(*obj, roundtripped);
    obj.clone().non_secure_erase();
}

#[cfg(feature = "getrandom")]
#[test]
fn random_secret_constructors() -> Result<(), getrandom::Error> {
    let secret = SecretKey::random()?;
    assert_eq!(SecretKey::from_secret_bytes(secret.to_secret_bytes()), Ok(secret));

    let keypair = Keypair::random()?;
    assert_eq!(
        PublicKey::from_keypair(&keypair),
        PublicKey::from_secret_key(&SecretKey::from_keypair(&keypair))
    );

    let scalar = Scalar::random()?;
    assert!(scalar <= Scalar::MAX);

    let scalar = NonZeroScalar::random()?;
    assert!(scalar <= NonZeroScalar::MAX);

    let session = secp256k1::musig::SessionSecretRand::random()?;
    assert_ne!(session.to_secret_bytes(), [0; 32]);
    Ok(())
}

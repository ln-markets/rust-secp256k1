#![cfg(feature = "serde")]

extern crate postcard;
extern crate secp256k1;
extern crate serde_json;

use core::fmt;

#[cfg(feature = "silent_payments")]
use secp256k1::silent_payments::recipient::Label;
use secp256k1::{
    ecdh, ecdsa, musig, schnorr, Keypair, NonZeroScalar, Parity, PublicKey, Scalar, SecretKey,
    XOnlyPublicKey,
};
use serde::de::value::{Error as ValueError, SeqDeserializer};
use serde::de::{DeserializeOwned, Deserializer, Visitor};
use serde_test::{assert_tokens, Configure, Token};

// Arbitrary key data.

#[rustfmt::skip]
static SK_BYTES: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x16, 0x17, 0x18, 0x19, 0x20, 0x21, 0x22, 0x23,
    0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x30, 0x31,
    0x0f, 0x10, 0x1f, 0xa0, 0xa9, 0xaa, 0xaf, 0xff,
];

#[rustfmt::skip]
static PK_BYTES: [u8; 33] = [
    0x02,
    0x18, 0x84, 0x57, 0x81, 0xf6, 0x31, 0xc4, 0x8f,
    0x1c, 0x97, 0x09, 0xe2, 0x30, 0x92, 0x06, 0x7d,
    0x06, 0x83, 0x7f, 0x30, 0xaa, 0x0c, 0xd0, 0x54,
    0x4a, 0xc8, 0x87, 0xfe, 0x91, 0xdd, 0xd1, 0x66,
];

#[rustfmt::skip]
static XONLY_PK_BYTES: [u8; 32] = [
    0x18, 0x84, 0x57, 0x81, 0xf6, 0x31, 0xc4, 0x8f,
    0x1c, 0x97, 0x09, 0xe2, 0x30, 0x92, 0x06, 0x7d,
    0x06, 0x83, 0x7f, 0x30, 0xaa, 0x0c, 0xd0, 0x54,
    0x4a, 0xc8, 0x87, 0xfe, 0x91, 0xdd, 0xd1, 0x66,
];

// The MuSig2 types are serialized as byte strings; postcard prefixes those
// with a single varint length byte.
#[rustfmt::skip]
static MUSIG_PUBLIC_NONCE_BYTES: [u8; 67] = [
    0x42,
    0x03, 0xf4, 0xa3, 0x61, 0xab, 0xd3, 0xd5, 0x05,
    0x35, 0xbe, 0x08, 0x42, 0x1d, 0xbc, 0x73, 0xb0,
    0xa8, 0xf5, 0x95, 0x65, 0x4a, 0xe3, 0x23, 0x8a,
    0xfc, 0xaf, 0x25, 0x99, 0xf9, 0x4e, 0x25, 0x20,
    0x4c, 0x03, 0x6b, 0xa1, 0x74, 0x21, 0x44, 0x33,
    0xe2, 0x1f, 0x5c, 0xd0, 0xfc, 0xb1, 0x4b, 0x03,
    0x8e, 0xb4, 0x0b, 0x05, 0xb7, 0xe7, 0xc8, 0x20,
    0xdd, 0x21, 0xaa, 0x56, 0x8f, 0xdb, 0x0a, 0x9d,
    0xe4, 0xd7,
];

#[rustfmt::skip]
static MUSIG_AGGREGATED_NONCE_BYTES: [u8; 67] = [
    0x42,
    0x02, 0x18, 0xc3, 0x0f, 0xe0, 0xf5, 0x67, 0xa4,
    0xa9, 0xc0, 0x5e, 0xb4, 0x83, 0x5e, 0x27, 0x35,
    0x41, 0x9c, 0xf3, 0x0f, 0x83, 0x4c, 0x9c, 0xe2,
    0xfe, 0x34, 0x30, 0xf0, 0x21, 0xba, 0x4e, 0xac,
    0xd5, 0x03, 0x11, 0x2e, 0x97, 0xbc, 0xf6, 0xa0,
    0x22, 0xd2, 0x36, 0xd7, 0x1a, 0x93, 0x57, 0x82,
    0x4a, 0x2b, 0x19, 0x51, 0x5f, 0x98, 0x01, 0x31,
    0xb3, 0x97, 0x0b, 0x08, 0x7c, 0xad, 0xf9, 0x4c,
    0xc4, 0xa7,
];

#[rustfmt::skip]
static MUSIG_PARTIAL_SIG_BYTES: [u8; 33] = [
    0x20,
    0x28, 0x9e, 0xeb, 0x2f, 0x5e, 0xfc, 0x31, 0x4a,
    0xa6, 0xd8, 0x7b, 0xf5, 0x81, 0x25, 0x04, 0x3c,
    0x96, 0xd1, 0x5a, 0x00, 0x7d, 0xb4, 0xb6, 0xaa,
    0xaa, 0xc7, 0xd1, 0x80, 0x86, 0xf4, 0x9a, 0x99,
];

#[rustfmt::skip]
static SCHNORR_SIG_BYTES: [u8; 64] = [
    0x14, 0xd0, 0xbf, 0x1a, 0x89, 0x53, 0x50, 0x6f,
    0xb4, 0x60, 0xf5, 0x8b, 0xe1, 0x41, 0xaf, 0x76,
    0x7f, 0xd1, 0x12, 0x53, 0x5f, 0xb3, 0x92, 0x2e,
    0xf2, 0x17, 0x30, 0x8e, 0x2c, 0x26, 0x70, 0x6f,
    0x1e, 0xeb, 0x43, 0x2b, 0x3d, 0xba, 0x9a, 0x01,
    0x08, 0x2f, 0x9e, 0x4d, 0x4e, 0xf5, 0x67, 0x8a,
    0xd0, 0xd9, 0xd5, 0x32, 0xc0, 0xdf, 0xa9, 0x07,
    0xb5, 0x68, 0x72, 0x2d, 0x0b, 0x01, 0x19, 0xba,
];

#[rustfmt::skip]
static ECDSA_SIG_DER_BYTES: [u8; 71] = [
    0x30, 0x45, 0x02, 0x21, 0x00, 0x9d, 0x0b, 0xad,
    0x57, 0x67, 0x19, 0xd3, 0x2a, 0xe7, 0x6b, 0xed,
    0xb3, 0x4c, 0x77, 0x48, 0x66, 0x67, 0x3c, 0xbd,
    0xe3, 0xf4, 0xe1, 0x29, 0x51, 0x55, 0x5c, 0x94,
    0x08, 0xe6, 0xce, 0x77, 0x4b, 0x02, 0x20, 0x28,
    0x76, 0xe7, 0x10, 0x2f, 0x20, 0x4f, 0x6b, 0xfe,
    0xe2, 0x6c, 0x96, 0x7c, 0x39, 0x26, 0xce, 0x70,
    0x2c, 0xf9, 0x7d, 0x4b, 0x01, 0x00, 0x62, 0xe1,
    0x93, 0xf7, 0x63, 0x19, 0x0f, 0x67, 0x76,
];

fn secret_key() -> SecretKey {
    SecretKey::from_secret_bytes(SK_BYTES).expect("failed to create sk from slice")
}

fn postcard_serialize<T: serde::Serialize>(t: &T) -> Vec<u8> {
    // 72 bytes (maximum DER signature size) plus a length byte.
    const BUF_SIZE: usize = 128;

    let mut buf = [0u8; BUF_SIZE];
    postcard::to_slice(t, &mut buf).expect("postcard serialization").to_vec()
}

fn json_round_trip<T>(t: &T, json: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
{
    assert_eq!(serde_json::to_string(t).unwrap(), json);

    let de: T = serde_json::from_str(json).unwrap();
    assert_eq!(de, *t);
}

#[test]
fn postcard_secret_key() {
    let sk = secret_key();
    assert_eq!(postcard_serialize(&sk), SK_BYTES);

    let de: SecretKey = postcard::from_bytes(&SK_BYTES).unwrap();
    assert_eq!(de, sk);
}

#[test]
fn postcard_public_key() {
    let pk = PublicKey::from_slice(&PK_BYTES).expect("failed to create pk from slice");
    assert_eq!(postcard_serialize(&pk), &PK_BYTES as &[u8]);

    let de: PublicKey = postcard::from_bytes(&PK_BYTES).unwrap();
    assert_eq!(de, pk);
}

#[test]
fn postcard_keypair() {
    let kp = Keypair::from_secret_bytes(SK_BYTES).expect("failed to create keypair");
    assert_eq!(postcard_serialize(&kp), SK_BYTES);

    let de: Keypair = postcard::from_bytes(&SK_BYTES).unwrap();
    assert_eq!(de, kp);
}

#[test]
fn postcard_x_only_public_key() {
    let pk = XOnlyPublicKey::from_byte_array(XONLY_PK_BYTES)
        .expect("failed to create xonly pk from slice");
    assert_eq!(postcard_serialize(&pk), XONLY_PK_BYTES);

    let de: XOnlyPublicKey = postcard::from_bytes(&XONLY_PK_BYTES).unwrap();
    assert_eq!(de, pk);
}

#[test]
fn postcard_parity() {
    let parity = Parity::Even;
    assert_eq!(postcard_serialize(&parity), &[0x00]);

    let de: Parity = postcard::from_bytes(&[0x00]).unwrap();
    assert_eq!(de, parity);

    let parity = Parity::Odd;
    assert_eq!(postcard_serialize(&parity), &[0x01]);

    let de: Parity = postcard::from_bytes(&[0x01]).unwrap();
    assert_eq!(de, parity);
}

#[test]
fn postcard_scalar() {
    let scalar = Scalar::from_be_bytes(SK_BYTES).unwrap();
    assert_eq!(postcard_serialize(&scalar), SK_BYTES);

    let de: Scalar = postcard::from_bytes(&SK_BYTES).unwrap();
    assert_eq!(de, scalar);
}

#[test]
fn postcard_schnorr_signature() {
    let sig = schnorr::Signature::from_byte_array(SCHNORR_SIG_BYTES);
    let ser = postcard_serialize(&sig);
    assert_eq!(ser[0], SCHNORR_SIG_BYTES.len() as u8);
    assert_eq!(&ser[1..], &SCHNORR_SIG_BYTES[..]);

    let de: schnorr::Signature = postcard::from_bytes(&ser).unwrap();
    assert_eq!(de, sig);
}

#[test]
fn postcard_ecdsa_signature() {
    let sig = ecdsa::Signature::from_der(&ECDSA_SIG_DER_BYTES).unwrap();
    let ser = postcard_serialize(&sig);
    assert_eq!(ser[0], ECDSA_SIG_DER_BYTES.len() as u8);
    assert_eq!(&ser[1..], &ECDSA_SIG_DER_BYTES[..]);

    let de: ecdsa::Signature = postcard::from_bytes(&ser).unwrap();
    assert_eq!(de, sig);
}

#[test]
fn postcard_shared_secret() {
    let secret = ecdh::SharedSecret::from_secret_bytes(SK_BYTES);
    let ser = postcard_serialize(&secret);
    assert_eq!(ser[0], SK_BYTES.len() as u8);
    assert_eq!(&ser[1..], &SK_BYTES[..]);

    let de: ecdh::SharedSecret = postcard::from_bytes(&ser).unwrap();
    assert_eq!(de, secret);
}

#[test]
fn scalar_human_readable() {
    let scalar = Scalar::from_be_bytes(SK_BYTES).unwrap();
    let hex = "0001020304050607161718192021222324252627282930310f101fa0a9aaafff";

    assert_tokens(&scalar.readable(), &[Token::Str(hex)]);
}

#[test]
fn postcard_non_zero_scalar() {
    let scalar = NonZeroScalar::from_be_bytes(SK_BYTES).unwrap();
    let hex = "0001020304050607161718192021222324252627282930310f101fa0a9aaafff";
    assert_tokens(&scalar.readable(), &[Token::Str(hex)]);

    let ser = postcard_serialize(&scalar);
    assert_eq!(ser, SK_BYTES);
    assert_eq!(postcard::from_bytes::<NonZeroScalar>(&ser).unwrap(), scalar);

    assert!(postcard::from_bytes::<NonZeroScalar>(&[0u8; 32]).is_err());
}

#[test]
fn postcard_musig() {
    let public_nonce: musig::PublicNonce = postcard::from_bytes(&MUSIG_PUBLIC_NONCE_BYTES).unwrap();
    assert_eq!(postcard_serialize(&public_nonce), MUSIG_PUBLIC_NONCE_BYTES);

    let aggregated_nonce: musig::AggregatedNonce =
        postcard::from_bytes(&MUSIG_AGGREGATED_NONCE_BYTES).unwrap();
    assert_eq!(postcard_serialize(&aggregated_nonce), MUSIG_AGGREGATED_NONCE_BYTES);

    let partial_sig: musig::PartialSignature =
        postcard::from_bytes(&MUSIG_PARTIAL_SIG_BYTES).unwrap();
    assert_eq!(postcard_serialize(&partial_sig), MUSIG_PARTIAL_SIG_BYTES);
}

#[cfg(feature = "silent_payments")]
#[test]
fn postcard_label() {
    let label = Label::parse(&PK_BYTES).expect("failed to parse label");

    assert_eq!(postcard_serialize(&label), &PK_BYTES as &[u8]);

    let de: Label = postcard::from_bytes(&PK_BYTES).unwrap();

    assert_eq!(de, label);
}

#[test]
fn json_secret_key() {
    let sk = secret_key();

    json_round_trip(&sk, "\"0001020304050607161718192021222324252627282930310f101fa0a9aaafff\"");
}

#[test]
fn json_public_key() {
    let pk = PublicKey::from_slice(&PK_BYTES).expect("failed to create pk from slice");

    json_round_trip(&pk, "\"0218845781f631c48f1c9709e23092067d06837f30aa0cd0544ac887fe91ddd166\"");
}

#[cfg(feature = "silent_payments")]
#[test]
fn json_silent_payments_label() {
    let label = Label::parse(&PK_BYTES).expect("failed to create label from slice");

    json_round_trip(
        &label,
        "\"0218845781f631c48f1c9709e23092067d06837f30aa0cd0544ac887fe91ddd166\"",
    );
}

#[test]
fn json_keypair() {
    let kp = Keypair::from_secret_bytes(SK_BYTES).expect("failed to create keypair");

    json_round_trip(&kp, "\"0001020304050607161718192021222324252627282930310f101fa0a9aaafff\"");
}

#[test]
fn json_parity() {
    json_round_trip(&Parity::Even, "0");
    json_round_trip(&Parity::Odd, "1");
}

#[test]
fn json_x_only_public_key() {
    let pk = XOnlyPublicKey::from_byte_array(XONLY_PK_BYTES)
        .expect("failed to create xonly pk from slice");

    json_round_trip(&pk, "\"18845781f631c48f1c9709e23092067d06837f30aa0cd0544ac887fe91ddd166\"");
}

#[test]
fn json_scalar() {
    let scalar = Scalar::from_be_bytes(SK_BYTES).unwrap();

    json_round_trip(
        &scalar,
        "\"0001020304050607161718192021222324252627282930310f101fa0a9aaafff\"",
    );
}

#[test]
fn json_schnorr_signature() {
    let sig = schnorr::Signature::from_byte_array(SCHNORR_SIG_BYTES);

    json_round_trip(
        &sig,
        "\"14d0bf1a8953506fb460f58be141af767fd112535fb3922ef217308e2c26706f\
         1eeb432b3dba9a01082f9e4d4ef5678ad0d9d532c0dfa907b568722d0b0119ba\"",
    );
}

#[test]
fn json_ecdsa_signature() {
    let sig = ecdsa::Signature::from_der(&ECDSA_SIG_DER_BYTES).unwrap();

    json_round_trip(
        &sig,
        "\"30450221009d0bad576719d32ae76bedb34c774866673cbde3f4e12951555c9408\
         e6ce774b02202876e7102f204f6bfee26c967c3926ce702cf97d4b010062e193f7\
         63190f6776\"",
    );
}

#[test]
fn json_shared_secret() {
    let secret = ecdh::SharedSecret::from_secret_bytes(SK_BYTES);

    json_round_trip(
        &secret,
        "\"0001020304050607161718192021222324252627282930310f101fa0a9aaafff\"",
    );
}

#[test]
fn json_musig() {
    let public_nonce: musig::PublicNonce = postcard::from_bytes(&MUSIG_PUBLIC_NONCE_BYTES).unwrap();
    json_round_trip(
        &public_nonce,
        "\"03f4a361abd3d50535be08421dbc73b0a8f595654ae3238afcaf2599f94e2520\
         4c036ba174214433e21f5cd0fcb14b038eb40b05b7e7c820dd21aa568fdb0a9de4d7\"",
    );

    let aggregated_nonce: musig::AggregatedNonce =
        postcard::from_bytes(&MUSIG_AGGREGATED_NONCE_BYTES).unwrap();
    json_round_trip(
        &aggregated_nonce,
        "\"0218c30fe0f567a4a9c05eb4835e2735419cf30f834c9ce2fe3430f021ba4eac\
         d503112e97bcf6a022d236d71a9357824a2b19515f980131b3970b087cadf94cc4a7\"",
    );

    let partial_sig: musig::PartialSignature =
        postcard::from_bytes(&MUSIG_PARTIAL_SIG_BYTES).unwrap();
    json_round_trip(
        &partial_sig,
        "\"289eeb2f5efc314aa6d87bf58125043c96d15a007db4b6aaaac7d18086f49a99\"",
    );
}

struct LaxSeqDeserializer<'a>(&'a [u8]);

impl<'de> Deserializer<'de> for LaxSeqDeserializer<'_> {
    type Error = ValueError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(SeqDeserializer::new(self.0.iter().copied()))
    }

    fn is_human_readable(&self) -> bool { false }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

#[test]
fn trailing_bytes_rejected() {
    fn check<T: DeserializeOwned + fmt::Debug>(bytes: &[u8]) {
        T::deserialize(LaxSeqDeserializer(bytes)).expect("exact length should deserialize");

        let mut extended = bytes.to_vec();
        extended.push(0x00);
        let err = T::deserialize(LaxSeqDeserializer(&extended)).unwrap_err();
        let want = format!("invalid length {}", extended.len());
        assert!(err.to_string().starts_with(&want));
    }

    check::<SecretKey>(&SK_BYTES);
    check::<Keypair>(&SK_BYTES);
    check::<Scalar>(&SK_BYTES);
    check::<NonZeroScalar>(&SK_BYTES);
    check::<PublicKey>(&PK_BYTES);
    check::<XOnlyPublicKey>(&XONLY_PK_BYTES);
    #[cfg(feature = "silent_payments")]
    check::<Label>(&PK_BYTES);
}

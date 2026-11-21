// SPDX-License-Identifier: CC0-1.0

//! Structs and functionality related to the ECDSA signature algorithm.

mod error;
#[cfg(feature = "recovery")]
mod recovery;
pub mod serialized_signature;

use core::{fmt, ptr, str};

pub(crate) use self::error::InvalidDerSignatureErrorInner;
#[cfg(feature = "recovery")]
pub use self::error::InvalidRecoveryIdError;
pub use self::error::{InvalidCompactSignatureError, InvalidDerSignatureError};
#[cfg(feature = "recovery")]
pub use self::recovery::{RecoverableSignature, RecoveryId};
pub use self::serialized_signature::SerializedSignature;
use crate::ffi::CPtr;
use crate::{
    ecdsa, ffi, Error, FromHexError, Message, PublicKey, Secp256k1, SecretKey, Signing,
    Verification,
};

/// An ECDSA signature
#[derive(Copy, Clone, PartialOrd, Ord, PartialEq, Eq, Hash)]
pub struct Signature(pub(crate) ffi::Signature);
impl_fast_comparisons!(Signature);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self, f) }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let sig = self.serialize_der();
        sig.fmt(f)
    }
}

impl str::FromStr for Signature {
    type Err = FromHexError<InvalidDerSignatureError>;
    fn from_str(s: &str) -> Result<Signature, Self::Err> {
        let bytes = hex::HexSliceToBytesIter::new(s).map_err(|_| FromHexError::invalid_length())?;
        let len = bytes.len();
        if len > serialized_signature::MAX_LEN {
            return Err(FromHexError::invalid_length());
        }

        let mut buf = [0u8; serialized_signature::MAX_LEN];
        for (dst, byte) in buf.iter_mut().zip(bytes) {
            *dst = byte.map_err(|_| FromHexError::invalid_hex())?;
        }
        Signature::from_der(&buf[..len]).map_err(FromHexError::invalid)
    }
}

impl Signature {
    #[inline]
    /// Converts a DER-encoded byte slice to a signature
    ///
    /// This function will accept any valid DER encoded signature, even if the encoded numbers are
    /// out of range.
    ///
    /// If you want to parse the entire Bitcoin chain, you should use [`from_der_lax`] until
    /// BIP-0066 is active (block height 363725), and then [`from_der`]. Out of range numbers on
    /// the chain pre-BIP-0066 may parse successfully with [`from_der`] but never verify for any
    /// message or pubkey, and a [`from_der_lax`] fallback only on error will not catch these.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDerSignatureError`] if `data` is empty or is not a valid DER encoding of a
    /// signature.
    ///
    /// [`from_der`]: Self::from_der
    /// [`from_der_lax`]: Self::from_der_lax
    pub fn from_der(data: &[u8]) -> Result<Signature, InvalidDerSignatureError> {
        if data.is_empty() {
            return Err(InvalidDerSignatureError(InvalidDerSignatureErrorInner::Empty));
        }

        unsafe {
            let mut ret = ffi::Signature::new();
            if ffi::secp256k1_ecdsa_signature_parse_der(
                ffi::secp256k1_context_static,
                &mut ret,
                data.as_c_ptr(),
                data.len(),
            ) == 1
            {
                Ok(Signature(ret))
            } else {
                Err(InvalidDerSignatureError(InvalidDerSignatureErrorInner::InvalidEncoding))
            }
        }
    }

    /// Converts a 64-byte compact-encoded byte array to a signature.
    ///
    /// # Examples
    ///
    /// ```
    /// use secp256k1::ecdsa::Signature;
    ///
    /// let bytes = [
    ///     0x66, 0x73, 0xff, 0xad, 0x21, 0x47, 0x74, 0x1f,
    ///     0x04, 0x77, 0x2b, 0x6f, 0x92, 0x1f, 0x0b, 0xa6,
    ///     0xaf, 0x0c, 0x1e, 0x77, 0xfc, 0x43, 0x9e, 0x65,
    ///     0xc3, 0x6d, 0xed, 0xf4, 0x09, 0x2e, 0x88, 0x98,
    ///     0x4c, 0x1a, 0x97, 0x16, 0x52, 0xe0, 0xad, 0xa8,
    ///     0x80, 0x12, 0x0e, 0xf8, 0x02, 0x5e, 0x70, 0x9f,
    ///     0xff, 0x20, 0x80, 0xc4, 0xa3, 0x9a, 0xae, 0x06,
    ///     0x8d, 0x12, 0xee, 0xd0, 0x09, 0xb6, 0x8c, 0x89,
    /// ];
    /// let signature = Signature::from_compact(bytes).unwrap();
    /// assert_eq!(signature.serialize_compact(), bytes);
    ///
    /// // Convert a slice to an array, checking its length before parsing.
    /// let slice: &[u8] = &bytes;
    /// let signature = Signature::from_compact(slice.try_into().unwrap()).unwrap();
    /// assert_eq!(signature.serialize_compact(), bytes);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`InvalidCompactSignatureError`] if `data` does not represent a valid signature.
    pub fn from_compact(data: [u8; 64]) -> Result<Signature, InvalidCompactSignatureError> {
        unsafe {
            let mut ret = ffi::Signature::new();
            if ffi::secp256k1_ecdsa_signature_parse_compact(
                ffi::secp256k1_context_static,
                &mut ret,
                data.as_c_ptr(),
            ) == 1
            {
                Ok(Signature(ret))
            } else {
                Err(InvalidCompactSignatureError)
            }
        }
    }

    /// Converts a "lax DER"-encoded byte slice to a signature. This is basically
    /// only useful for validating signatures in the Bitcoin blockchain from before
    /// 2016. It should never be used in new applications. This library does not
    /// support serializing to this "format"
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDerSignatureError`] if `data` is empty or is not a valid "lax DER" encoding
    /// of a signature.
    pub fn from_der_lax(data: &[u8]) -> Result<Signature, InvalidDerSignatureError> {
        if data.is_empty() {
            return Err(InvalidDerSignatureError(InvalidDerSignatureErrorInner::Empty));
        }

        unsafe {
            let mut ret = ffi::Signature::new();
            if ffi::ecdsa_signature_parse_der_lax(
                ffi::secp256k1_context_static,
                &mut ret,
                data.as_c_ptr(),
                data.len(),
            ) == 1
            {
                Ok(Signature(ret))
            } else {
                Err(InvalidDerSignatureError(InvalidDerSignatureErrorInner::InvalidEncoding))
            }
        }
    }

    /// Normalizes a signature to a "low S" form. In ECDSA, signatures are
    /// of the form (r, s) where r and s are numbers lying in some finite
    /// field. The verification equation will pass for (r, s) iff it passes
    /// for (r, -s), so it is possible to ``modify'' signatures in transit
    /// by flipping the sign of s. This does not constitute a forgery since
    /// the signed message still cannot be changed, but for some applications,
    /// changing even the signature itself can be a problem. Such applications
    /// require a "strong signature". It is believed that ECDSA is a strong
    /// signature except for this ambiguity in the sign of s, so to accommodate
    /// these applications libsecp256k1 considers signatures for which s is in
    /// the upper half of the field range invalid. This eliminates the
    /// ambiguity.
    ///
    /// However, for some systems, signatures with high s-values are considered
    /// valid. (For example, parsing the historic Bitcoin blockchain requires
    /// this.) For these applications we provide this normalization function,
    /// which ensures that the s value lies in the lower half of its range.
    pub fn normalize_s(&mut self) {
        unsafe {
            // Ignore return value, which indicates whether the sig
            // was already normalized. We don't care.
            ffi::secp256k1_ecdsa_signature_normalize(
                ffi::secp256k1_context_static,
                self.as_mut_c_ptr(),
                self.as_c_ptr(),
            );
        }
    }

    #[inline]
    /// Serializes the signature in DER format
    pub fn serialize_der(&self) -> SerializedSignature {
        let mut data = [0u8; serialized_signature::MAX_LEN];
        let mut len: usize = serialized_signature::MAX_LEN;
        unsafe {
            let err = ffi::secp256k1_ecdsa_signature_serialize_der(
                ffi::secp256k1_context_static,
                data.as_mut_ptr(),
                &mut len,
                self.as_c_ptr(),
            );
            debug_assert!(err == 1);
            SerializedSignature::from_raw_parts(data, len)
        }
    }

    #[inline]
    /// Serializes the signature in compact format
    pub fn serialize_compact(&self) -> [u8; 64] {
        let mut ret = [0u8; 64];
        unsafe {
            let err = ffi::secp256k1_ecdsa_signature_serialize_compact(
                ffi::secp256k1_context_static,
                ret.as_mut_c_ptr(),
                self.as_c_ptr(),
            );
            debug_assert!(err == 1);
        }
        ret
    }

    /// Verifies an ECDSA signature for `msg` using `pk`.
    ///
    /// The signature must be normalized or verification will fail (see [`Signature::normalize_s`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IncorrectSignature`] if this signature is not valid for `msg` and `pk`.
    #[inline]
    pub fn verify(&self, msg: impl Into<Message>, pk: &PublicKey) -> Result<(), Error> {
        ecdsa::verify(self, msg, pk)
    }
}

impl CPtr for Signature {
    type Target = ffi::Signature;

    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

/// Creates a new signature from a FFI signature
impl From<ffi::Signature> for Signature {
    #[inline]
    fn from(sig: ffi::Signature) -> Signature { Signature(sig) }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Signature {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&self.serialize_der())
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Signature {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            d.deserialize_str(crate::serde_util::FromStrVisitor::new(
                "a hex string representing a DER encoded Signature",
            ))
        } else {
            d.deserialize_bytes(crate::serde_util::BytesVisitor::new(
                "raw byte stream, that represents a DER encoded Signature",
                Signature::from_der,
            ))
        }
    }
}

fn sign_ecdsa_with_noncedata_pointer(
    msg: impl Into<Message>,
    sk: &SecretKey,
    noncedata: Option<&[u8; 32]>,
) -> Signature {
    let msg = msg.into();
    unsafe {
        let mut ret = ffi::Signature::new();
        let noncedata_ptr = match noncedata {
            Some(arr) => arr.as_c_ptr().cast::<ffi::types::c_void>(),
            None => ptr::null(),
        };
        // We can assume the return value because it's not possible to construct
        // an invalid signature from a valid `Message` and `SecretKey`
        let res = crate::with_global_context(
            |secp: &Secp256k1<crate::AllPreallocated>| {
                ffi::secp256k1_ecdsa_sign(
                    secp.ctx.as_ptr(),
                    &mut ret,
                    msg.as_c_ptr(),
                    sk.as_c_ptr(),
                    ffi::secp256k1_nonce_function_rfc6979,
                    noncedata_ptr,
                )
            },
            &sk.to_secret_bytes(),
        );

        assert_eq!(res, 1);

        Signature::from(ret)
    }
}

/// Constructs a signature for `msg` using the secret key `sk` and an RFC6979 nonce
/// mixed with best-effort auxiliary randomness.
/// Use [`sign_deterministic`] when reproducible signatures are required.
pub fn sign(msg: impl Into<Message>, sk: &SecretKey) -> Signature {
    sign_ecdsa_with_noncedata_pointer(msg, sk, Some(&crate::random::weak_random32()))
}

/// Constructs a deterministic signature for `msg` using the secret key `sk` and RFC6979 nonce.
/// No auxiliary randomness is used. Prefer [`sign`] unless reproducible signatures are required.
pub fn sign_deterministic(msg: impl Into<Message>, sk: &SecretKey) -> Signature {
    sign_ecdsa_with_noncedata_pointer(msg, sk, None)
}

/// Constructs a signature for `msg` using the secret key `sk` and RFC6979 nonce
/// and includes 32 bytes of noncedata in the nonce generation via inclusion in
/// one of the hash operations during nonce generation. This is useful when multiple
/// signatures are needed for the same [`Message`] and [`SecretKey`] while still using RFC6979.
pub fn sign_with_noncedata(
    msg: impl Into<Message>,
    sk: &SecretKey,
    noncedata: &[u8; 32],
) -> Signature {
    sign_ecdsa_with_noncedata_pointer(msg, sk, Some(noncedata))
}

fn sign_grind_with_check(
    msg: impl Into<Message>,
    sk: &SecretKey,
    check: impl Fn(&ffi::Signature) -> bool,
) -> Signature {
    let mut entropy_p: *const ffi::types::c_void = ptr::null();
    let mut counter: u32 = 0;
    let mut extra_entropy = [0u8; 32];
    let msg = msg.into();
    loop {
        unsafe {
            let mut ret = ffi::Signature::new();
            // We can assume the return value because it's not possible to construct
            // an invalid signature from a valid `Message` and `SecretKey`
            let res = crate::with_global_context(
                |secp: &Secp256k1<crate::AllPreallocated>| {
                    ffi::secp256k1_ecdsa_sign(
                        secp.ctx.as_ptr(),
                        &mut ret,
                        msg.as_c_ptr(),
                        sk.as_c_ptr(),
                        ffi::secp256k1_nonce_function_rfc6979,
                        entropy_p,
                    )
                },
                &sk.to_secret_bytes(),
            );
            assert_eq!(res, 1);

            if check(&ret) {
                return Signature::from(ret);
            }

            counter += 1;
            extra_entropy[..4].copy_from_slice(&counter.to_le_bytes());
            entropy_p = extra_entropy.as_c_ptr().cast::<ffi::types::c_void>();

            // When fuzzing, these checks will usually spinloop forever, so just short-circuit them.
            #[cfg(secp256k1_fuzz)]
            return Signature::from(ret);
        }
    }
}

/// Constructs a signature for `msg` using the secret key `sk`, RFC6979 nonce
/// and "grinds" the nonce by passing extra entropy if necessary to produce
/// a signature that is less than 71 - `bytes_to_grind` bytes. The number
/// of signing operation performed by this function is exponential in the
/// number of bytes grinded.
///
/// If a high value is passed for `bytes_to_grind`, the function can hang indefinitely due to
/// ballooning computational complexity. As such, you should not pass an unbounded or
/// attacker-controlled value for `bytes_to_grind`. If possible, you should use a const.
///
/// # Panics
///
/// If `bytes_to_grind` is greater than 71.
pub fn sign_grind_r(msg: impl Into<Message>, sk: &SecretKey, bytes_to_grind: usize) -> Signature {
    assert!(bytes_to_grind <= 71);
    let len_check = |s: &ffi::Signature| der_length_check(s, 71 - bytes_to_grind);
    sign_grind_with_check(msg, sk, len_check)
}

/// Constructs a signature for `msg` using the secret key `sk`, RFC6979 nonce
/// and "grinds" the nonce by passing extra entropy if necessary to produce
/// a signature that is less than 71 bytes and compatible with the low r
/// signature implementation of bitcoin core. In average, this function
/// will perform two signing operations.
pub fn sign_low_r(msg: impl Into<Message>, sk: &SecretKey) -> Signature {
    sign_grind_with_check(msg, sk, compact_sig_has_zero_first_bit)
}

impl<C: Signing> Secp256k1<C> {
    /// Constructs a signature for `msg` using the secret key `sk` and an RFC6979 nonce
    /// mixed with best-effort auxiliary randomness. Requires a signing-capable context.
    #[deprecated(since = "0.33.0", note = "use ecdsa::sign instead")]
    pub fn sign_ecdsa(&self, msg: impl Into<Message>, sk: &SecretKey) -> Signature {
        self::sign(msg, sk)
    }

    /// Constructs a signature for `msg` using the secret key `sk` and RFC6979 nonce
    /// and includes 32 bytes of noncedata in the nonce generation via inclusion in
    /// one of the hash operations during nonce generation. This is useful when multiple
    /// signatures are needed for the same [`Message`] and [`SecretKey`] while still using RFC6979.
    /// Requires a signing-capable context.
    #[deprecated(since = "0.33.0", note = "use ecdsa::sign_with_noncedata instead")]
    pub fn sign_ecdsa_with_noncedata(
        &self,
        msg: impl Into<Message>,
        sk: &SecretKey,
        noncedata: &[u8; 32],
    ) -> Signature {
        self::sign_with_noncedata(msg, sk, noncedata)
    }

    /// Constructs a signature for `msg` using the secret key `sk`, RFC6979 nonce
    /// and "grinds" the nonce by passing extra entropy if necessary to produce
    /// a signature that is less than 71 - `bytes_to_grind` bytes. The number
    /// of signing operation performed by this function is exponential in the
    /// number of bytes grinded.
    /// Requires a signing capable context.
    #[deprecated(since = "0.33.0", note = "use ecdsa::sign_grind_r instead")]
    pub fn sign_ecdsa_grind_r(
        &self,
        msg: impl Into<Message>,
        sk: &SecretKey,
        bytes_to_grind: usize,
    ) -> Signature {
        self::sign_grind_r(msg, sk, bytes_to_grind)
    }

    /// Constructs a signature for `msg` using the secret key `sk`, RFC6979 nonce
    /// and "grinds" the nonce by passing extra entropy if necessary to produce
    /// a signature that is less than 71 bytes and compatible with the low r
    /// signature implementation of bitcoin core. In average, this function
    /// will perform two signing operations.
    /// Requires a signing capable context.
    #[deprecated(since = "0.33.0", note = "use ecdsa::sign_low_r instead")]
    pub fn sign_ecdsa_low_r(&self, msg: impl Into<Message>, sk: &SecretKey) -> Signature {
        self::sign_low_r(msg, sk)
    }
}

impl<C: Verification> Secp256k1<C> {
    /// Checks that `sig` is a valid ECDSA signature for `msg` using the public
    /// key `pubkey`. Returns `Ok(())` on success. Note that this function cannot
    /// be used for Bitcoin consensus checking since there may exist signatures
    /// which OpenSSL would verify but not libsecp256k1, or vice-versa. Requires a
    /// verify-capable context.
    ///
    /// ```rust
    /// # #[cfg(all(feature = "getrandom", feature = "alloc"))] {
    /// # use secp256k1::{Keypair, Secp256k1, Message, Error};
    /// #
    /// # let secp = Secp256k1::new();
    /// # let keypair = Keypair::random().unwrap();
    /// # let (secret_key, public_key) = (keypair.secret_key(), keypair.public_key());
    /// #
    /// let message = Message::from_digest_slice(&[0xab; 32]).expect("32 bytes");
    /// let sig = secp.sign_ecdsa(message, &secret_key);
    /// assert_eq!(secp.verify_ecdsa(message, &sig, &public_key), Ok(()));
    ///
    /// let message = Message::from_digest_slice(&[0xcd; 32]).expect("32 bytes");
    /// assert_eq!(secp.verify_ecdsa(message, &sig, &public_key), Err(Error::IncorrectSignature));
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::IncorrectSignature`] if `sig` is not a valid signature for `msg` and `pk`.
    #[inline]
    #[deprecated(since = "0.33.0", note = "use ecdsa::verify instead")]
    pub fn verify_ecdsa(
        &self,
        msg: impl Into<Message>,
        sig: &Signature,
        pk: &PublicKey,
    ) -> Result<(), Error> {
        self::verify(sig, msg, pk)
    }
}

/// Checks that `sig` is a valid ECDSA signature for `msg` using the public
/// key `pubkey`. Returns `Ok(())` on success. Note that this function cannot
/// be used for Bitcoin consensus checking since there may exist signatures
/// which OpenSSL would verify but not libsecp256k1, or vice-versa.
///
/// ```rust
/// # #[cfg(feature = "getrandom")] {
/// # use secp256k1::{ecdsa, Keypair, Message, Error};
/// #
/// # let keypair = Keypair::random().unwrap();
/// # let (secret_key, public_key) = (keypair.secret_key(), keypair.public_key());
/// #
/// let message = Message::from_digest_slice(&[0xab; 32]).expect("32 bytes");
/// let sig = ecdsa::sign(message, &secret_key);
/// assert_eq!(ecdsa::verify(&sig, message, &public_key), Ok(()));
///
/// let message = Message::from_digest_slice(&[0xcd; 32]).expect("32 bytes");
/// assert_eq!(ecdsa::verify(&sig, message, &public_key), Err(Error::IncorrectSignature));
/// # }
/// ```
///
/// # Errors
///
/// Returns [`Error::IncorrectSignature`] if `sig` is not a valid signature for `msg` and `pk`.
#[inline]
pub fn verify(sig: &Signature, msg: impl Into<Message>, pk: &PublicKey) -> Result<(), Error> {
    let msg = msg.into();
    unsafe {
        let res = ffi::secp256k1_ecdsa_verify(
            ffi::secp256k1_context_static,
            sig.as_c_ptr(),
            msg.as_c_ptr(),
            pk.as_c_ptr(),
        );
        if res == 0 {
            Err(Error::IncorrectSignature)
        } else {
            Ok(())
        }
    }
}

pub(crate) fn compact_sig_has_zero_first_bit(sig: &ffi::Signature) -> bool {
    let mut compact = [0u8; 64];
    unsafe {
        let err = ffi::secp256k1_ecdsa_signature_serialize_compact(
            ffi::secp256k1_context_static,
            compact.as_mut_c_ptr(),
            sig,
        );
        debug_assert!(err == 1);
    }
    compact[0] < 0x80
}

pub(crate) fn der_length_check(sig: &ffi::Signature, max_len: usize) -> bool {
    let mut ser_ret = [0u8; 72];
    let mut len: usize = ser_ret.len();
    unsafe {
        let err = ffi::secp256k1_ecdsa_signature_serialize_der(
            ffi::secp256k1_context_static,
            ser_ret.as_mut_c_ptr(),
            &mut len,
            sig,
        );
        debug_assert!(err == 1);
    }
    len <= max_len
}

#[cfg(test)]
mod tests {
    use crate::ecdsa::{InvalidCompactSignatureError, Signature};
    use crate::Scalar;

    #[test]
    fn test_from_compact_min_r_and_min_s() {
        // From libsecp256k1: "The signature must consist of a 32-byte big endian R value, followed
        // by a 32-byte big endian S value. If R or S fall outside of [0..order-1], the encoding is
        // invalid. R and S with value 0 are allowed in the encoding."
        let r = Scalar::ZERO;
        let s = Scalar::ZERO;
        let mut bytes: [u8; 64] = [0; 64];
        bytes[..32].copy_from_slice(&r.to_be_bytes());
        bytes[32..].copy_from_slice(&s.to_be_bytes());

        assert!(Signature::from_compact(bytes).is_ok())
    }

    #[test]
    fn test_from_compact_max_r_and_max_s() {
        let r = Scalar::MAX;
        let s = Scalar::MAX;
        let mut bytes: [u8; 64] = [0; 64];
        bytes[..32].copy_from_slice(&r.to_be_bytes());
        bytes[32..].copy_from_slice(&s.to_be_bytes());

        assert!(Signature::from_compact(bytes).is_ok())
    }

    #[test]
    fn test_from_compact_invalid_r() {
        let r = Scalar::MAX;
        let s = Scalar::MAX;
        let mut bytes: [u8; 64] = [0; 64];
        bytes[..32].copy_from_slice(&r.to_be_bytes());
        bytes[32..].copy_from_slice(&s.to_be_bytes());
        bytes[31] += 1;

        assert_eq!(Signature::from_compact(bytes), Err(InvalidCompactSignatureError))
    }

    #[test]
    fn test_from_compact_invalid_s() {
        let r = Scalar::MAX;
        let s = Scalar::MAX;
        let mut bytes: [u8; 64] = [0; 64];
        bytes[..32].copy_from_slice(&r.to_be_bytes());
        bytes[32..].copy_from_slice(&s.to_be_bytes());
        bytes[63] += 1;

        assert_eq!(Signature::from_compact(bytes), Err(InvalidCompactSignatureError))
    }
}

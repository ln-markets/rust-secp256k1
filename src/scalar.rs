// SPDX-License-Identifier: CC0-1.0

//! Provides [`Scalar`] and related types.
//!
//! In elliptic curve cryptography scalars are non-point values that can be used to multiply
//! points. The most common type of scalars are private keys. However not all scalars are private
//! keys. They can even be public *values*. To make handling them safer and easier this module
//! provides the [`Scalar`] type and related.

use core::{fmt, ops, str};

#[cfg(feature = "serde")]
use serde::de::Error as _;
#[cfg(feature = "serde")]
use serde::ser::SerializeTuple;

use crate::constants;

/// Positive 256-bit integer guaranteed to be less than the secp256k1 curve order.
///
/// The difference between [`SecretKey`] and [`Scalar`] is that [`Scalar`]
/// doesn't guarantee being securely usable as a private key.
///
/// **Warning: the operations on this type are NOT constant time!**
/// Using this with secret values is not advised.
///
/// [`SecretKey`]: crate::SecretKey
// Internal representation is big endian to match what `libsecp256k1` uses.
// Also easier to implement comparison.
// Debug impl omitted for now, the bytes may be secret
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Scalar([u8; 32]);
impl_pretty_debug!(Scalar);
impl_non_secure_erase!(Scalar, 0, [0u8; 32]);

const MAX_RAW: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40,
];

impl Scalar {
    /// [`Scalar`] representing `0`
    pub const ZERO: Scalar = Scalar(constants::ZERO);
    /// [`Scalar`] representing `1`
    pub const ONE: Scalar = Scalar(constants::ONE);
    /// Maximum valid value: `curve_order - 1`
    pub const MAX: Scalar = Scalar(MAX_RAW);

    /// Generates a random scalar using the system random number generator.
    ///
    /// # Errors
    ///
    /// Returns an error if the system random number generator fails.
    #[cfg(feature = "getrandom")]
    pub fn random() -> Result<Self, getrandom::Error> {
        loop {
            let bytes = crate::random::strong_random32()?;
            // unlikely to go past MAX
            if let Ok(scalar) = Scalar::from_be_bytes(bytes) {
                break Ok(scalar);
            }
        }
    }

    /// Generates a random scalar using supplied RNG
    #[cfg(feature = "rand")]
    #[deprecated(
        since = "0.34.0",
        note = "use Scalar::random instead (requires the getrandom feature)"
    )]
    pub fn random_custom<R: rand::Rng + rand::CryptoRng>(mut rng: R) -> Self {
        let mut bytes = [0u8; 32];
        loop {
            rng.fill_bytes(&mut bytes);
            // unlikely to go past MAX
            if let Ok(scalar) = Scalar::from_be_bytes(bytes) {
                break scalar;
            }
        }
    }

    /// Tries to deserialize from big endian bytes.
    ///
    /// **Security warning:** this function is not constant time!
    /// Passing secret data is not recommended.
    ///
    /// # Errors
    ///
    /// Returns error when the value is above the curve order.
    pub fn from_be_bytes(value: [u8; 32]) -> Result<Self, OutOfRangeError> {
        // Lexicographic ordering of arrays of the same length is same as ordering of BE numbers
        if value <= MAX_RAW {
            Ok(Scalar(value))
        } else {
            Err(OutOfRangeError {})
        }
    }

    /// Tries to deserialize from little endian bytes.
    ///
    /// **Security warning:** this function is not constant time!
    /// Passing secret data is not recommended.
    ///
    /// # Errors
    ///
    /// Returns error when the value is above the curve order.
    pub fn from_le_bytes(mut value: [u8; 32]) -> Result<Self, OutOfRangeError> {
        value.reverse();
        Self::from_be_bytes(value)
    }

    /// Serializes to big endian bytes
    pub fn to_be_bytes(self) -> [u8; 32] { self.0 }

    /// Serializes to little endian bytes
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut res = self.0;
        res.reverse();
        res
    }

    // returns a reference to internal bytes
    // non-public to not leak the internal representation
    pub(crate) fn as_be_bytes(&self) -> &[u8; 32] { &self.0 }

    pub(crate) fn as_c_ptr(&self) -> *const u8 {
        use secp256k1_sys::CPtr;

        self.as_be_bytes().as_c_ptr()
    }

    /// Constructor for unit testing.
    #[cfg(test)]
    #[cfg(all(feature = "rand", feature = "std"))]
    #[allow(deprecated)] // Exercise the compatibility constructor.
    pub fn test_random() -> Self { Self::random_custom(rand::rng()) }

    /// Constructor for unit testing.
    #[cfg(test)]
    #[cfg(not(all(feature = "rand", feature = "std")))]
    pub fn test_random() -> Self {
        loop {
            if let Ok(ret) = Self::from_be_bytes(crate::test_random_32_bytes()) {
                return ret;
            }
        }
    }
}
impl<I> ops::Index<I> for Scalar
where
    [u8]: ops::Index<I>,
{
    type Output = <[u8] as ops::Index<I>>::Output;

    #[inline]
    fn index(&self, index: I) -> &Self::Output { &self.0[index] }
}

impl From<crate::SecretKey> for Scalar {
    fn from(value: crate::SecretKey) -> Self { Scalar(value.to_secret_bytes()) }
}

/// Positive 256-bit integer guaranteed to be non-zero and less than the secp256k1 curve order.
///
/// This is a [`Scalar`] that is statically known not to be zero, which makes it usable in places
/// where a zero scalar would be invalid, such as multiplicative tweaks.
///
/// [`SecretKey`]: crate::SecretKey
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NonZeroScalar(Scalar);
impl_pretty_debug!(NonZeroScalar);
impl_non_secure_erase!(NonZeroScalar, 0, Scalar::ONE);

impl NonZeroScalar {
    /// [`NonZeroScalar`] representing `1`
    pub const ONE: NonZeroScalar = NonZeroScalar(Scalar::ONE);
    /// Maximum valid value: `curve_order - 1`
    pub const MAX: NonZeroScalar = NonZeroScalar(Scalar::MAX);

    /// Generates a random non-zero scalar using the system random number generator.
    ///
    /// # Errors
    ///
    /// Returns an error if the system random number generator fails.
    #[cfg(feature = "getrandom")]
    pub fn random() -> Result<Self, getrandom::Error> {
        loop {
            let bytes = crate::random::strong_random32()?;
            // unlikely to be zero or go past MAX
            if let Ok(scalar) = NonZeroScalar::from_be_bytes(bytes) {
                break Ok(scalar);
            }
        }
    }

    /// Tries to construct a [`NonZeroScalar`] from `scalar`.
    ///
    /// # Errors
    ///
    /// Returns [`OutOfRangeError`] when `scalar` is zero.
    pub fn new(scalar: Scalar) -> Result<Self, OutOfRangeError> {
        if scalar == Scalar::ZERO {
            Err(OutOfRangeError {})
        } else {
            Ok(NonZeroScalar(scalar))
        }
    }

    /// Tries to deserialize from big endian bytes
    ///
    /// **Security warning:** this function is not constant time!
    /// Passing secret data is not recommended.
    ///
    /// # Errors
    ///
    /// Returns [`OutOfRangeError`] when the value is zero or not less than the curve order.
    pub fn from_be_bytes(value: [u8; 32]) -> Result<Self, OutOfRangeError> {
        Scalar::from_be_bytes(value).and_then(Self::new)
    }

    /// Tries to deserialize from little endian bytes
    ///
    /// **Security warning:** this function is not constant time!
    /// Passing secret data is not recommended.
    ///
    /// # Errors
    ///
    /// Returns [`OutOfRangeError`] when the value is zero or not less than the curve order.
    pub fn from_le_bytes(mut value: [u8; 32]) -> Result<Self, OutOfRangeError> {
        value.reverse();
        Self::from_be_bytes(value)
    }

    /// Serializes to big endian bytes
    pub fn to_be_bytes(self) -> [u8; 32] { self.0.to_be_bytes() }

    /// Serializes to little endian bytes
    pub fn to_le_bytes(self) -> [u8; 32] { self.0.to_le_bytes() }

    /// Returns this value as a [`Scalar`].
    pub fn to_scalar(self) -> Scalar { self.0 }

    pub(crate) fn as_c_ptr(&self) -> *const u8 { self.0.as_c_ptr() }

    /// Constructor for unit testing.
    #[cfg(test)]
    pub fn test_random() -> Self {
        loop {
            if let Ok(ret) = Self::new(Scalar::test_random()) {
                return ret;
            }
        }
    }
}

impl<I> ops::Index<I> for NonZeroScalar
where
    [u8]: ops::Index<I>,
{
    type Output = <[u8] as ops::Index<I>>::Output;

    #[inline]
    fn index(&self, index: I) -> &Self::Output { &self.0[index] }
}

impl From<NonZeroScalar> for Scalar {
    fn from(value: NonZeroScalar) -> Self { value.0 }
}

impl From<crate::SecretKey> for NonZeroScalar {
    fn from(value: crate::SecretKey) -> Self {
        // A valid secret key is always non-zero and less than the curve order.
        NonZeroScalar(Scalar::from(value))
    }
}

/// Error returned when the value of a scalar is out of range.
///
/// That is, when it is not less than the curve order, or, for [`NonZeroScalar`], when it is zero.
// Intentionally doesn't implement `Copy` to improve forward compatibility.
// Same reason for `non_exhaustive`.
#[allow(missing_copy_implementations)]
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct OutOfRangeError {}

impl fmt::Display for OutOfRangeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt("the value is not a member of secp256k1 field", f)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OutOfRangeError {}

impl str::FromStr for Scalar {
    type Err = OutOfRangeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode_to_array(s).map_err(|_| OutOfRangeError {}).and_then(Scalar::from_be_bytes)
    }
}

impl str::FromStr for NonZeroScalar {
    type Err = OutOfRangeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Scalar::from_str(s).and_then(NonZeroScalar::new)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Scalar {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            crate::serde_util::serialize_hex_32(self.as_be_bytes(), s)
        } else {
            let mut tuple = s.serialize_tuple(32)?;
            for byte in self.as_be_bytes().iter() {
                tuple.serialize_element(byte)?;
            }
            tuple.end()
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Scalar {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            d.deserialize_str(crate::serde_util::FromStrVisitor::new(
                "a hex string representing 32 byte Scalar",
            ))
        } else {
            let visitor = crate::serde_util::Tuple32Visitor::new("raw 32 bytes Scalar", |bytes| {
                Scalar::from_be_bytes(bytes)
            });
            d.deserialize_tuple(32, visitor)
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for NonZeroScalar {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NonZeroScalar {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Scalar::deserialize(d).and_then(|s| {
            NonZeroScalar::new(s).map_err(|_| {
                D::Error::invalid_value(
                    serde::de::Unexpected::Other("zero scalar"),
                    &"a non-zero scalar",
                )
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_zero_scalar_rejects_zero() {
        assert_eq!(NonZeroScalar::new(Scalar::ZERO), Err(OutOfRangeError {}));
        assert_eq!(NonZeroScalar::from_be_bytes([0; 32]), Err(OutOfRangeError {}));
        assert_eq!(NonZeroScalar::from_le_bytes([0; 32]), Err(OutOfRangeError {}));
    }

    #[test]
    fn non_zero_scalar_rejects_out_of_range() {
        assert!(matches!(NonZeroScalar::from_be_bytes([0xff; 32]), Err(OutOfRangeError {})));
        assert!(matches!(NonZeroScalar::from_le_bytes([0xff; 32]), Err(OutOfRangeError {})));
    }

    #[test]
    fn non_zero_scalar_accepts_valid() {
        assert_eq!(NonZeroScalar::new(Scalar::ONE), Ok(NonZeroScalar::ONE));
        assert_eq!(NonZeroScalar::new(Scalar::MAX), Ok(NonZeroScalar::MAX));
        assert_eq!(NonZeroScalar::from_be_bytes(MAX_RAW), Ok(NonZeroScalar::MAX));

        let scalar = NonZeroScalar::test_random();
        assert_eq!(NonZeroScalar::from_be_bytes(scalar.to_be_bytes()), Ok(scalar));
        assert_eq!(NonZeroScalar::from_le_bytes(scalar.to_le_bytes()), Ok(scalar));
        assert_eq!(scalar.to_be_bytes(), scalar.to_scalar().to_be_bytes());
        assert_eq!(Scalar::from(scalar), scalar.to_scalar());
    }

    #[test]
    fn non_zero_scalar_from_secret_key() {
        let sk = crate::SecretKey::test_random();
        assert_eq!(NonZeroScalar::from(sk).to_be_bytes(), sk.to_secret_bytes());
    }
}

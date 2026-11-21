// SPDX-License-Identifier: CC0-1.0

//! Error types for parsing keys.

use core::convert::Infallible;
use core::fmt;

/// Error returned when bytes are not a valid secret key.
///
/// A valid secret key is non-zero and less than the curve order when interpreted as a big-endian
/// unsigned integer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidSecretKeyError;

impl From<Infallible> for InvalidSecretKeyError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidSecretKeyError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("secret key is zero or not less than the curve order")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidSecretKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

/// Error returned when bytes are not a valid public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPublicKeyError(pub(super) InvalidPublicKeyErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum InvalidPublicKeyErrorInner {
    /// The input is neither 33 bytes (compressed) nor 65 bytes (uncompressed) long.
    InvalidLength {
        /// The length of the input.
        len: usize,
    },
    /// The input does not encode a point on the curve.
    InvalidEncoding,
}

impl From<Infallible> for InvalidPublicKeyError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidPublicKeyError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use InvalidPublicKeyErrorInner as E;

        match self.0 {
            E::InvalidLength { len } =>
                write!(f, "invalid public key length {} (expected 33 or 65 bytes)", len),
            E::InvalidEncoding => f.write_str("public key does not encode a point on the curve"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidPublicKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use InvalidPublicKeyErrorInner as E;

        match self.0 {
            E::InvalidEncoding | E::InvalidLength { len: _ } => None,
        }
    }
}

/// Error returned when bytes are not a valid x-only public key.
///
/// A valid x-only public key is the x coordinate of a point on the curve.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidXOnlyPublicKeyError;

impl From<Infallible> for InvalidXOnlyPublicKeyError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidXOnlyPublicKeyError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("x-only public key is not the x coordinate of a point on the curve")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidXOnlyPublicKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

// SPDX-License-Identifier: CC0-1.0

//! Error types for parsing ECDSA signatures.

use core::convert::Infallible;
use core::fmt;

/// Error returned when a 64-byte compact encoding is not a valid ECDSA signature.
///
/// The encoding is invalid if either of the 32-byte big-endian values `r` or `s` is not less than
/// the curve order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidCompactSignatureError;

impl From<Infallible> for InvalidCompactSignatureError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidCompactSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("compact signature has an r or s value not less than the curve order")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidCompactSignatureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

/// Error returned when bytes are not a valid DER-encoded ECDSA signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidDerSignatureError(pub(crate) InvalidDerSignatureErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InvalidDerSignatureErrorInner {
    /// The input is empty.
    Empty,
    /// The input is not a valid DER encoding of a signature.
    InvalidEncoding,
}

impl From<Infallible> for InvalidDerSignatureError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidDerSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use InvalidDerSignatureErrorInner as E;

        match self.0 {
            E::Empty => f.write_str("DER signature is empty"),
            E::InvalidEncoding => f.write_str("signature is not a valid DER encoding"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidDerSignatureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use InvalidDerSignatureErrorInner as E;

        match self.0 {
            E::Empty | E::InvalidEncoding => None,
        }
    }
}

/// Error returned when conversion from an integer to [`RecoveryId`] fails.
///
/// [`RecoveryId`]: super::RecoveryId
#[cfg(feature = "recovery")]
// Intentionally doesn't implement Copy.
#[allow(missing_copy_implementations)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRecoveryIdError(pub(super) i32);

#[cfg(feature = "recovery")]
impl From<Infallible> for InvalidRecoveryIdError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "recovery")]
impl fmt::Display for InvalidRecoveryIdError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid value {} for RecoveryId - must be between 0 and 3", self.0)
    }
}

#[cfg(feature = "recovery")]
#[cfg(feature = "std")]
impl std::error::Error for InvalidRecoveryIdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self(_) = self;
        None
    }
}

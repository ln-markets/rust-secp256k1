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

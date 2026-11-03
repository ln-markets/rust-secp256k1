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

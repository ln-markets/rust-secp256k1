// SPDX-License-Identifier: CC0-1.0

//! Provide all the binding functions and methods to be used from the perspective of the
//! silentpayments sender.

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::mem::MaybeUninit;

use crate::ffi::{self, silent_payments as ffi_sp, CPtr};
use crate::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

/// Struct to store the data from a single recipient address.
/// This struct serves as an input argument to [`create_outputs`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Recipient {
    scan_pubkey: PublicKey,
    spend_pubkey: PublicKey,
}

impl Recipient {
    /// Creates a new [`Recipient`]
    ///
    /// # Note:
    ///
    /// The spend public key named `spend_pubkey` may have been optionally tweaked with
    /// a label by the recipient. Whether `spend_pubkey` has actually been tagged with
    /// a label is irrelevant for the sender. As a documentation convention in this API,
    /// `unlabeled_spend_pubkey` is used to indicate when the unlabeled spend public key
    /// must be used.
    pub fn new(scan_pubkey: &PublicKey, spend_pubkey: &PublicKey) -> Self {
        Self { scan_pubkey: *scan_pubkey, spend_pubkey: *spend_pubkey }
    }
}

/// Creates Silent Payment outputs for recipient(s).
///
/// Given a list of n secret keys a_1...a_n (one for each Silent Payment
/// eligible input to spend), a serialized outpoint, and a list of recipients,
/// create the taproot outputs. Inputs with conditional branches or multiple
/// public keys are excluded from Silent Payment eligible inputs; see BIP-0352
/// for more information.
///
/// `lexmin_outpoint` refers to the smallest outpoint lexicographically
/// from the transaction inputs (both Silent Payment eligible and non-eligible
/// inputs). This value MUST be the smallest outpoint out of ALL of the
/// transaction inputs, otherwise the recipient will be unable to find the
/// payment. Determining the smallest outpoint from the list of transaction
/// inputs is the responsibility of the caller. It is strongly recommended
/// that implementations ensure they are doing this correctly by using the
/// test vectors from BIP-0352.
///
/// When creating more than one generated output, all of the generated outputs
/// MUST be included in the final transaction. Dropping any of the generated
/// outputs from the final transaction may make all or some of the outputs
/// unfindable by the recipient.
///
/// # Arguments
///
/// * `recipients` - slice of [`Recipient`]. The recipients will be grouped by scan public key
///   (as specified in BIP-0352), but the generated outputs are returned to match the original
///   ordering of `recipients`. This ensures the caller is able to match the generated outputs
///   to the correct Silent Payment addresses. The same recipient can be passed multiple times
///   to create multiple outputs for the same recipient.
/// * `lexmin_outpoint` - serialized (36-byte) smallest outpoint (lexicographically) from the transaction inputs
/// * `keypairs` - slice of [`Keypair`]s of taproot inputs (pass an empty slice if no
///   taproot inputs are used).
/// * `seckeys` - slice of [`SecretKey`]s of non-taproot inputs (pass an empty slice if no
///   non-taproot inputs are used).
///
/// # Returns
///
/// A vector of x-only public keys, one per recipient. Outputs are ordered to match the
/// ordering of `recipients`, i.e., the vector element zero is the generated output for
/// the first [`Recipient`] in `recipients`.
///
/// # Errors
///
/// * [`CreateOutputError::NoRecipients`] - if `recipients` is empty.
/// * [`CreateOutputError::NoSecretKeys`] - if no secret key material is provided, i.e.,
///   both `keypairs` and `seckeys` are empty slices.
/// * [`CreateOutputError::DerivationFailed`] - failure occurs when one of the following occurs:
///   - Input secret keys sum to 0 (negligible probability if at least
///     one of the input secret keys is uniformly random and independent of all other keys).
///   - A hash output is not a valid scalar (negligible probability per hash evaluation).
///   - Any group (i.e. recipients sharing the same scan public key) exceeds the protocol limit of
///     [`crate::silent_payments::RECIPIENT_GROUP_LIMIT`] outputs directed to it.
pub fn create_outputs(
    recipients: &[Recipient],
    lexmin_outpoint: &[u8; 36],
    keypairs: &[Keypair],
    seckeys: &[SecretKey],
) -> Result<Vec<XOnlyPublicKey>, CreateOutputError> {
    if recipients.is_empty() {
        return Err(CreateOutputError::NoRecipients);
    }

    if keypairs.is_empty() && seckeys.is_empty() {
        return Err(CreateOutputError::NoSecretKeys);
    }

    let mut seed = [0u8; 32];

    for key in keypairs {
        for (this, that) in seed.iter_mut().zip(key.to_secret_bytes().iter()) {
            *this ^= *that;
        }
    }
    for key in seckeys {
        for (this, that) in seed.iter_mut().zip(key.to_secret_bytes().iter()) {
            *this ^= *that;
        }
    }

    let ffi_keypairs: Vec<*const ffi::Keypair> =
        keypairs.iter().map(|key| key.as_c_ptr()).collect();

    let (ffi_keypairs, n_keypairs) = if ffi_keypairs.is_empty() {
        (core::ptr::null(), 0_usize)
    } else {
        (ffi_keypairs.as_c_ptr(), ffi_keypairs.len())
    };

    let ffi_seckeys: Vec<*const u8> = seckeys.iter().map(|key| key.as_c_ptr()).collect();

    let (ffi_seckeys, n_seckeys) = if ffi_seckeys.is_empty() {
        (core::ptr::null(), 0_usize)
    } else {
        (ffi_seckeys.as_c_ptr(), ffi_seckeys.len())
    };

    let mut outputs = vec![MaybeUninit::<ffi::XOnlyPublicKey>::uninit(); recipients.len()];
    let mut ffi_outputs: Vec<_> = outputs.iter_mut().map(|k| k.as_mut_ptr()).collect();

    let ffi_recipients: Vec<_> = recipients
        .iter()
        .enumerate()
        .map(|(index, recipient)| {
            // SAFETY: `PublicKey` has repr(transparent) so we can convert to `ffi::PublicKey`,
            // which implements Copy
            unsafe {
                ffi_sp::Recipient::new(
                    *recipient.scan_pubkey.as_c_ptr(),
                    *recipient.spend_pubkey.as_c_ptr(),
                    index,
                )
            }
        })
        .collect();

    let mut ffi_recipients: Vec<_> =
        ffi_recipients.iter().map(|recipient| recipient as *const _).collect();

    let res = crate::with_global_context(
        |secp: &Secp256k1<crate::AllPreallocated>| unsafe {
            ffi_sp::secp256k1_silentpayments_sender_create_outputs(
                secp.ctx().as_ptr(),
                ffi_outputs.as_mut_c_ptr(),
                ffi_recipients.as_mut_c_ptr(),
                recipients.len(),
                lexmin_outpoint.as_c_ptr(),
                ffi_keypairs,
                n_keypairs,
                ffi_seckeys,
                n_seckeys,
            )
        },
        &seed,
    );

    seed.fill(0);

    if res == 1 {
        Ok(outputs.into_iter().map(|o| XOnlyPublicKey::from(unsafe { o.assume_init() })).collect())
    } else {
        Err(CreateOutputError::DerivationFailed)
    }
}

/// Error produced while creating Silent Payment outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreateOutputError {
    /// No recipients were provided.
    NoRecipients,
    /// No secret key material was provided (at least one keypair or secret key is required).
    NoSecretKeys,
    /// Failed to derive the Silent Payment outputs; see [`create_outputs`] for details.
    DerivationFailed,
}

impl From<Infallible> for CreateOutputError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for CreateOutputError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NoRecipients => f.write_str("no recipients provided"),
            Self::NoSecretKeys => f.write_str(
                "no secret key material provided; need at least one keypair or secret key",
            ),
            Self::DerivationFailed =>
                f.write_str("failed while deriving Silent Payment output x-only public keys"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CreateOutputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoRecipients | Self::NoSecretKeys | Self::DerivationFailed => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPOINT: [u8; 36] = [7u8; 36];

    fn test_keypair() -> Keypair {
        Keypair::from_secret_bytes([1u8; 32]).expect("deterministic, shouldn't fail")
    }

    fn test_recipient() -> Recipient {
        let scan_pubkey = SecretKey::from_secret_bytes([2u8; 32])
            .expect("deterministic, shouldn't fail")
            .public_key();
        let spend_pubkey = SecretKey::from_secret_bytes([3u8; 32])
            .expect("deterministic, shouldn't fail")
            .public_key();
        Recipient::new(&scan_pubkey, &spend_pubkey)
    }

    #[test]
    fn create_outputs_empty_recipients() {
        let keypair = test_keypair();
        let res = create_outputs(&[], &OUTPOINT, &[keypair], &[]);
        assert!(matches!(res, Err(CreateOutputError::NoRecipients)));
    }

    #[test]
    fn create_outputs_no_secret_keys() {
        let recipient = test_recipient();
        let res = create_outputs(&[recipient], &OUTPOINT, &[], &[]);
        assert!(matches!(res, Err(CreateOutputError::NoSecretKeys)));
    }

    #[test]
    fn create_outputs_single_key_type() {
        let recipient = test_recipient();
        let keypair = test_keypair();
        let seckey =
            SecretKey::from_secret_bytes([1u8; 32]).expect("deterministic, shouldn't fail");

        let res = create_outputs(&[recipient], &OUTPOINT, &[], &[seckey]);
        assert!(res.is_ok());

        let res = create_outputs(&[recipient], &OUTPOINT, &[keypair], &[]);
        assert!(res.is_ok());
    }
}

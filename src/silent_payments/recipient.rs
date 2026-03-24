// SPDX-License-Identifier: CC0-1.0

//! Provide all the binding functions and methods to be used from the perspective of the
//! silentpayments recipient.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::mem::MaybeUninit;

use crate::ffi::{self, silent_payments as ffi_sp, CPtr};
use crate::{PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};

/// Struct to store Silent Payment label data.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(ffi_sp::Label);

impl Label {
    /// Parses a Silent Payments label.
    ///
    /// # Arguments:
    ///
    /// * `in33` - the 33-byte slice of the label to be parsed
    ///
    /// # Returns
    ///
    /// The resulting [`Label`].
    ///
    /// # Errors
    ///
    /// * [`LabelParseError`] - if the label could not be parsed.
    pub fn parse(in33: &[u8; 33]) -> Result<Self, LabelParseError> {
        let mut ffi_label = MaybeUninit::<ffi_sp::Label>::uninit();

        let res = unsafe {
            ffi_sp::secp256k1_silentpayments_recipient_label_parse(
                ffi::secp256k1_context_static,
                ffi_label.as_mut_ptr(),
                in33.as_c_ptr(),
            )
        };

        if res == 1 {
            Ok(Label(unsafe { ffi_label.assume_init() }))
        } else {
            Err(LabelParseError)
        }
    }

    /// Serializes a Silent Payments label.
    ///
    /// # Returns
    ///
    /// A 33-byte array with the serialized label.
    pub fn serialize(&self) -> [u8; 33] {
        let mut output = [0u8; 33];

        let res = unsafe {
            ffi_sp::secp256k1_silentpayments_recipient_label_serialize(
                ffi::secp256k1_context_static,
                output.as_mut_c_ptr(),
                self.as_c_ptr(),
            )
        };

        if res == 0 {
            unreachable!("Cannot fail if label_create or label_parse succeeded")
        }

        output
    }

    /// Creates a Silent Payment label tweak and label.
    ///
    /// Given a recipient's scan [`SecretKey`] and a label integer m, calculate the
    /// corresponding label tweak and label:
    ///
    /// ```text
    ///     label_tweak = hash(scan_key || m)
    ///           label = label_tweak * G
    /// ```
    /// <div class="warning">
    /// <b>WARNING:</b> Creating a large number of labels may significantly degrade
    /// scanning performance in certain Silent Payments wallet implementations,
    /// such as light clients. The scanning function exposed in this module,
    /// which is designed for full nodes, performs consistently even with hundreds
    /// of thousands of labels. Other implementations may not share this property
    /// or may be unable to use it due to lacking full transaction data.
    ///
    /// To maximize wallet interoperability, it is recommended to create only
    /// the change label (m = 0) and avoid distributing labeled addresses.
    /// </div>
    ///
    /// # Arguments
    ///
    /// * `scan_seckey` - the recipient's scan [`SecretKey`].
    /// * `m` - integer for the m-th label (0 is used for change outputs).
    ///
    /// # Returns
    ///
    /// A tuple ([`Label`], [`Scalar`]) where the first element is the label representation as a
    /// group element and the second is the label tweak as a scalar (an integer modulo the
    /// group order).
    ///
    /// # Errors
    ///
    /// * [`LabelCreateError`] - if label tweak is not a valid scalar (negligible probability per hash evaluation).
    pub fn create(scan_seckey: &SecretKey, m: u32) -> Result<(Self, Scalar), LabelCreateError> {
        let mut label = MaybeUninit::<ffi_sp::Label>::uninit();
        let mut label_tweak32 = [0u8; 32];

        let res = unsafe {
            crate::with_global_context(
                |secp: &Secp256k1<crate::AllPreallocated>| {
                    ffi_sp::secp256k1_silentpayments_recipient_label_create(
                        secp.ctx().as_ptr(),
                        label.as_mut_ptr(),
                        label_tweak32.as_mut_c_ptr(),
                        scan_seckey.as_c_ptr(),
                        m,
                    )
                },
                scan_seckey.as_secret_bytes(),
            )
        };

        if res == 1 {
            let label = Self(unsafe { label.assume_init() });
            let label_tweak = Scalar::from_be_bytes(label_tweak32)
                .expect("label_create would have failed if scalar were out of range");
            Ok((label, label_tweak))
        } else {
            Err(LabelCreateError)
        }
    }
}

impl CPtr for Label {
    type Target = ffi_sp::Label;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

impl fmt::LowerHex for Label {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for b in self.serialize() {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::LowerHex::fmt(self, f) }
}

impl core::str::FromStr for Label {
    type Err = LabelParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode_to_array(s).map_err(|_| LabelParseError).map(|label| Label::parse(&label))?
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Label {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            use serde::ser::SerializeTuple;

            let mut tuple = s.serialize_tuple(33)?;
            // Serialize in compressed form.
            for byte in self.serialize().iter() {
                tuple.serialize_element(&byte)?;
            }
            tuple.end()
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Label {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            use crate::serde_util::FromStrVisitor;

            d.deserialize_str(FromStrVisitor::new(
                "a hex string representing a Silent Payment Label",
            ))
        } else {
            use crate::serde_util::Tuple33Visitor;

            let visitor =
                Tuple33Visitor::new("a raw Silent Payment Label", |bytes| Self::parse(&bytes));
            d.deserialize_tuple(33, visitor)
        }
    }
}

/// Failed to create the label and label tweak.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabelCreateError;

impl From<Infallible> for LabelCreateError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for LabelCreateError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("failed to create the label and label tweak")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LabelCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

/// Failed to parse the serialized label.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabelParseError;

impl From<Infallible> for LabelParseError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for LabelParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("failed to parse the serialized label")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LabelParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

/// Creates Silent Payment labeled spend public key.
///
/// Given a recipient's spend public key and a label, calculate the
/// corresponding labeled spend public key:
///
/// ```text
///     labeled_spend_pubkey = unlabeled_spend_pubkey + label
/// ```
///
/// The result is used by the recipient to create a Silent Payment address,
/// consisting of the serialized and concatenated scan public key and
/// (labeled) spend public key.
///
/// # Arguments:
///
/// * `unlabeled_spend_pubkey` - the recipient's unlabeled spend [`PublicKey`].
/// * `label` - the recipient's [`Label`].
///
/// # Returns
///
/// The resulting labeled spend [`PublicKey`].
///
/// # Errors
///
/// * [`LabeledSpendPubkeyCreateError`] - if spend pubkey and label sum to zero (negligible probability for labels created according to BIP-0352).
pub fn create_labeled_spend_pubkey(
    unlabeled_spend_pubkey: &PublicKey,
    label: &Label,
) -> Result<PublicKey, LabeledSpendPubkeyCreateError> {
    let mut pubkey = MaybeUninit::<ffi::PublicKey>::uninit();

    let res = unsafe {
        ffi_sp::secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
            ffi::secp256k1_context_static,
            pubkey.as_mut_ptr(),
            unlabeled_spend_pubkey.as_c_ptr(),
            label.as_c_ptr(),
        )
    };

    if res == 1 {
        Ok(PublicKey::from(unsafe { pubkey.assume_init() }))
    } else {
        Err(LabeledSpendPubkeyCreateError)
    }
}

/// Failed to create labeled spend pubkey.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabeledSpendPubkeyCreateError;

impl From<Infallible> for LabeledSpendPubkeyCreateError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for LabeledSpendPubkeyCreateError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("failed to create labeled spend pubkey")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LabeledSpendPubkeyCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let Self = self;
        None
    }
}

/// Struct to store Silent Payment prevouts summary data.
///
/// This structure does not contain secret data.
///
/// The internal representation is implementation-defined and not guaranteed to be stable across
/// platforms or versions of this crate. Do not serialize it or otherwise rely on its layout; it
/// can, however, be freely copied and moved.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrevoutsSummary(ffi_sp::PrevoutsSummary);

impl PrevoutsSummary {
    /// Creates [`PrevoutsSummary`] from prevout public keys and transaction inputs.
    ///
    /// Given a list of n public keys A_1...A_n (one for each Silent Payment eligible input to
    /// spend) and a serialized `lexmin_outpoint`, create a [`PrevoutsSummary`] object. This object
    /// summarizes the prevout data from the transaction inputs needed for scanning.
    ///
    /// `lexmin_outpoint` refers to the smallest outpoint lexicographically
    /// from the transaction inputs (both Silent Payment eligible and non-eligible
    /// inputs). This value MUST be the smallest outpoint out of all of the
    /// transaction inputs, otherwise the recipient will be unable to find the
    /// payment.
    ///
    /// The public keys have to be passed in via two different parameter pairs, one
    /// for regular and one for x-only public keys, in order to avoid the need for
    /// users to convert to a common public key format before calling this function.
    /// The resulting data can be used for scanning on the recipient side.
    ///
    /// # Arguments
    ///
    /// * `lexmin_outpoint` - serialized smallest outpoint (lexicographically)
    ///   from the transaction inputs.
    /// * `xonly_pubkeys` - slice of taproot x-only public keys (pass an empty
    ///   slice if no taproot inputs are used).
    /// * `plain_pubkeys` - slice of non-taproot public keys (pass an empty
    ///   slice if no non-taproot inputs are used).
    ///
    /// # Returns
    ///
    /// A [`PrevoutsSummary`] struct, containing the summed public keys and the input hash.
    ///
    /// # Errors
    ///
    /// * [`PrevoutsSummaryError::NoPubkeys`] - if no prevout public keys are provided, i.e.,
    ///   both `xonly_pubkeys` and `plain_pubkeys` are empty slices.
    /// * [`PrevoutsSummaryError::CreationFailure`] - if the transaction is not a Silent Payment transaction.
    pub fn create(
        lexmin_outpoint: &[u8; 36],
        xonly_pubkeys: &[XOnlyPublicKey],
        plain_pubkeys: &[PublicKey],
    ) -> Result<Self, PrevoutsSummaryError> {
        if xonly_pubkeys.is_empty() && plain_pubkeys.is_empty() {
            return Err(PrevoutsSummaryError::NoPubkeys);
        }

        let keys: Vec<_> = plain_pubkeys.iter().map(|key| key.as_c_ptr()).collect();

        let (ffi_plain_pubkeys, n_plain_pubkeys) = if !keys.is_empty() {
            (keys.as_c_ptr(), keys.len())
        } else {
            (core::ptr::null(), 0_usize)
        };

        let keys: Vec<_> = xonly_pubkeys.iter().map(|key| key.as_c_ptr()).collect();

        let (ffi_xonly_pubkeys, n_xonly_pubkeys) = if !keys.is_empty() {
            (keys.as_c_ptr(), keys.len())
        } else {
            (core::ptr::null(), 0_usize)
        };

        let mut prevouts_summary = MaybeUninit::<ffi_sp::PrevoutsSummary>::uninit();

        let res = unsafe {
            ffi_sp::secp256k1_silentpayments_recipient_prevouts_summary_create(
                ffi::secp256k1_context_static,
                prevouts_summary.as_mut_ptr(),
                lexmin_outpoint.as_c_ptr(),
                ffi_xonly_pubkeys,
                n_xonly_pubkeys,
                ffi_plain_pubkeys,
                n_plain_pubkeys,
            )
        };

        if res == 1 {
            Ok(PrevoutsSummary(unsafe { prevouts_summary.assume_init() }))
        } else {
            Err(PrevoutsSummaryError::CreationFailure)
        }
    }
}

impl CPtr for PrevoutsSummary {
    type Target = ffi_sp::PrevoutsSummary;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

/// PrevoutsSummary errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrevoutsSummaryError {
    /// Failed to create the prevouts summary.
    CreationFailure,
    /// No prevout public keys were provided.
    NoPubkeys,
}

impl From<Infallible> for PrevoutsSummaryError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for PrevoutsSummaryError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::CreationFailure => f.write_str("failed to create the prevouts summary"),
            Self::NoPubkeys => f.write_str("no prevout public keys provided"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PrevoutsSummaryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoPubkeys | Self::CreationFailure => None,
        }
    }
}

/// Struct for holding a found output along with data needed to spend it later.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoundOutput(ffi_sp::FoundOutput);

impl FoundOutput {
    /// Returns the tweak needed to spend the output.
    pub fn tweak(self) -> Scalar {
        Scalar::from_be_bytes(self.0.tweak).expect("scan_outputs always produce a valid scalar")
    }

    /// Returns the x-only public key of this taproot output.
    pub fn output(self) -> XOnlyPublicKey { self.0.output.into() }

    /// Returns the label as a group element, if this output was found with it, [None] otherwise.
    pub fn label(self) -> Option<Label> {
        if self.0.found_with_label != 0 {
            Some(Label(self.0.label))
        } else {
            None
        }
    }
}

impl fmt::Debug for FoundOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FoundOutput")
            .field("output", &self.output())
            .field("tweak", &"<hidden>")
            .field("label", &self.label())
            .finish()
    }
}

impl CPtr for FoundOutput {
    type Target = ffi_sp::FoundOutput;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

impl fmt::Display for FoundOutput {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}", self.output()) }
}

/// Scans for Silent Payment transaction outputs.
///
/// Given a [`PrevoutsSummary`] object, a recipient's scan [`SecretKey`] and spend [`PublicKey`],
/// and the relevant transaction outputs, scan for outputs belonging to the recipient and return
/// the tweak(s) needed for spending the output(s). An optional label lookup closure can be passed
/// if the recipient uses labels.
/// This allows for checking if a [`Label`] exists in the recipient's label cache and retrieving
/// the label tweak during scanning.
///
/// If used, the `label_lookup` closure is called with the serialized 33-byte candidate label found
/// during scanning and should return `Some(label_tweak)` with the corresponding 32-byte label tweak
/// if the label exists in the recipient's label cache, or [None] otherwise. In some cases the
/// resulting tweak can be zero, but the output is still spendable with the spend secret key alone.
///
/// For creating the labels cache, [`Label::create`] and [`Label::serialize`] can be used.
///
/// This method requires the `std` feature, which is used to ensure panics from user-provided label
/// lookup closures cannot cross the FFI boundary during scanning; a panicking closure aborts the
/// process.
///
/// # Note:
///
/// Scanning is bounded to the [`crate::silent_payments::RECIPIENT_GROUP_LIMIT`] of 2323 Silent
/// Payment outputs per scan key specified by BIP-0352 and may miss outputs if a transaction contains
/// more outputs for a single scan public key than this limit.
///
/// # Arguments
///
/// * `tx_outputs` -  a slice to the transactions x-only public keys.
/// * `scan_seckey` - the recipient's [`SecretKey`].
/// * `prevouts_summary` - a reference to the transaction [`PrevoutsSummary`].
/// * `unlabeled_spend_pubkey` - a reference to the recipient's unlabeled spend [`PublicKey`].
/// * `label_lookup` - a closure that wraps the label cache. This function takes a 33-byte
///   serialized [`Label`] as an argument and returns the 32-byte label tweak if it exists. Should
///   be [None] if labels are not used.
///
/// # Returns
///
/// A vector of [`FoundOutput`]s.
///
/// # Errors
///
/// * [`ScanError::NoTxOutputs`] - if `tx_outputs` is empty.
/// * [`ScanError::InvalidTransaction`] - if the transaction is not a valid Silent Payment
///   transaction or the arguments are invalid.
#[cfg(feature = "std")]
pub fn scan_outputs<F>(
    tx_outputs: &[XOnlyPublicKey],
    scan_seckey: &SecretKey,
    prevouts_summary: &PrevoutsSummary,
    unlabeled_spend_pubkey: &PublicKey,
    label_lookup: Option<F>,
) -> Result<Vec<FoundOutput>, ScanError>
where
    F: for<'a> FnMut(&'a [u8; 33]) -> Option<[u8; 32]>,
{
    if tx_outputs.is_empty() {
        return Err(ScanError::NoTxOutputs);
    }

    type Context<F> = (F, [u8; 32]);

    // # Safety
    //
    // This callback prevents panics from crossing FFI boundaries by catching any panics from the
    // user-provided function and aborting the process. This is required for safety on Rust < 1.81
    // and maintains consistent behavior across all Rust versions.
    unsafe extern "C" fn safe_callback<F>(
        label33: *const u8,
        label_context: *const ffi::types::c_void,
    ) -> *const u8
    where
        F: for<'a> FnMut(&'a [u8; 33]) -> Option<[u8; 32]>,
    {
        let label33 = unsafe { &*label33.cast::<[u8; 33]>() };
        let (f, storage) =
            unsafe { &mut *(label_context as *mut ffi::types::c_void).cast::<Context<F>>() };
        match std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| f(label33))) {
            Ok(Some(tweak)) => {
                // Cannot return a pointer to `tweak` as that lives in this function's
                // (the callback) stack frame
                // on the other hand, `storage` remains valid for the duration of
                // recipient_scan_outputs.
                *storage = tweak;
                storage.as_ptr()
            }
            Ok(None) => core::ptr::null(),
            Err(_) => std::process::abort(), // mimics Rust 1.81+ behavior
        }
    }

    let mut context: Option<Context<F>> = label_lookup.map(|lookup| (lookup, [0u8; 32]));
    let (label_lookup, label_context): (ffi_sp::LabelLookup, _) = match context.as_mut() {
        Some(ctx) =>
            (Some(safe_callback::<F>), ctx as *mut Context<F> as *const ffi::types::c_void),
        None => (None, core::ptr::null()),
    };

    let ffi_tx_outputs: Vec<_> = tx_outputs.iter().map(|pubkey| pubkey.as_c_ptr()).collect();

    let mut found_outputs = vec![MaybeUninit::<ffi_sp::FoundOutput>::uninit(); tx_outputs.len()];
    let mut ffi_found_outputs: Vec<_> = found_outputs.iter_mut().map(|k| k.as_mut_ptr()).collect();
    let mut n_found_outputs: u32 = 0;

    let res = crate::with_global_context(
        |secp: &Secp256k1<crate::AllPreallocated>| unsafe {
            ffi_sp::secp256k1_silentpayments_recipient_scan_outputs(
                secp.ctx().as_ptr(),
                ffi_found_outputs.as_mut_c_ptr(),
                &mut n_found_outputs,
                ffi_tx_outputs.as_c_ptr(),
                tx_outputs.len(),
                scan_seckey.as_c_ptr(),
                prevouts_summary.as_c_ptr(),
                unlabeled_spend_pubkey.as_c_ptr(),
                label_lookup,
                label_context,
            )
        },
        scan_seckey.as_secret_bytes(),
    );

    if res == 1 {
        let found_outputs = found_outputs
            .iter()
            .take(n_found_outputs.try_into().expect("usize is at least 4 bytes wide"))
            .map(|o| FoundOutput(unsafe { o.assume_init() }))
            .collect();

        Ok(found_outputs)
    } else {
        Err(ScanError::InvalidTransaction)
    }
}

/// Error while scanning Silent Payment outputs
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// No transaction outputs were provided.
    NoTxOutputs,
    /// The transaction is not a valid Silent Payment transaction or the arguments are invalid.
    InvalidTransaction,
}

impl From<Infallible> for ScanError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NoTxOutputs => f.write_str("no transaction outputs provided"),
            Self::InvalidTransaction => f.write_str("failed while scanning Silent Payment outputs"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoTxOutputs | Self::InvalidTransaction => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPOINT: [u8; 36] = [7u8; 36];

    #[test]
    fn prevouts_summary_create_no_pubkeys() {
        let res = PrevoutsSummary::create(&OUTPOINT, &[], &[]);
        assert!(matches!(res, Err(PrevoutsSummaryError::NoPubkeys)));
    }

    #[test]
    #[cfg(feature = "std")]
    fn scan_outputs_empty_tx_outputs() {
        use crate::Keypair;

        let summary = {
            let keypair =
                Keypair::from_secret_bytes([1u8; 32]).expect("deterministic, shouldn't fail");
            let (xonly_pubkey, _) = keypair.x_only_public_key();
            PrevoutsSummary::create(&OUTPOINT, &[xonly_pubkey], &[])
                .expect("deterministic, shouldn't fail")
        };
        let scan_seckey =
            SecretKey::from_secret_bytes([2u8; 32]).expect("deterministic, shouldn't fail");
        let spend_pubkey = SecretKey::from_secret_bytes([3u8; 32])
            .expect("deterministic, shouldn't fail")
            .public_key();

        let res = scan_outputs(
            &[],
            &scan_seckey,
            &summary,
            &spend_pubkey,
            None::<fn(&[u8; 33]) -> Option<[u8; 32]>>,
        );
        assert!(matches!(res, Err(ScanError::NoTxOutputs)));
    }
}

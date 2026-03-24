//! Provide all the binding functions and methods to be used from the perspective of the
//! silentpayments recipient.
use std::vec;

use crate::ffi::{self, CPtr};
use crate::{from_hex, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};

/// Struct to store Silent Payment label data.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(ffi::silentpayments::recipient::Label);

/// Label errors.
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub enum LabelError {
    /// Failed to create the label and label tweak.
    CreationFailure,
    /// Failed to parse the serialized label.
    ParseFailure,
}

impl Label {
    /// Parse a Silent Payments label.
    ///
    /// # Arguments:
    /// * `in33` - the 33-byte slice of the label to be parsed
    ///
    /// # Returns
    /// The resulting [`Label`].
    ///
    /// # Errors
    /// * [`LabelError::ParseFailure`] - if the label could not be parsed.
    pub fn parse(in33: &[u8; 33]) -> Result<Self, LabelError> {
        let mut ffi_label =
            core::mem::MaybeUninit::<ffi::silentpayments::recipient::Label>::uninit();

        let res = unsafe {
            crate::with_global_context(
                |secp: &Secp256k1<crate::AllPreallocated>| {
                    ffi::silentpayments::recipient::label_parse(
                        secp.ctx().as_ptr(),
                        ffi_label.as_mut_ptr(),
                        in33.as_c_ptr(),
                    )
                },
                None,
            )
        };

        if res == 1 {
            Ok(unsafe { Label(ffi_label.assume_init()) })
        } else {
            Err(LabelError::ParseFailure)
        }
    }

    /// Serialize a Silent Payments label.
    ///
    /// This method is infallible.
    ///
    /// # Returns
    /// A 33-byte array with the serialized label.
    pub fn serialize(&self) -> [u8; 33] {
        let mut output = [0u8; 33];

        let res = unsafe {
            crate::with_global_context(
                |secp: &Secp256k1<crate::AllPreallocated>| {
                    ffi::silentpayments::recipient::label_serialize(
                        secp.ctx().as_ptr(),
                        output.as_mut_c_ptr(),
                        self.as_c_ptr(),
                    )
                },
                None,
            )
        };

        if res == 0 {
            unreachable!("Cannot fail if label_create succeeded")
        }

        output
    }

    /// Create Silent Payment label tweak and label.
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
    /// * `scan_seckey` - the recipient's scan [`SecretKey`].
    /// * `m` - integer for the m-th label (0 is used for change outputs).
    ///
    /// # Returns
    /// A tuple ([`Label`], [`Scalar`]) where the first element is the label representation as a
    /// group element and the second is the label tweak as a scalar (an integer modulo the
    /// group order).
    ///
    /// # Errors
    /// * [`LabelError`] - if label tweak is not a valid scalar (negligible probability per hash evaluation).
    pub fn create(scan_seckey: &SecretKey, m: u32) -> Result<(Self, Scalar), LabelError> {
        unsafe {
            let mut label =
                core::mem::MaybeUninit::<ffi::silentpayments::recipient::Label>::uninit();
            let mut label_tweak32 = [0u8; 32];

            let res = crate::with_global_context(
                |secp: &Secp256k1<crate::AllPreallocated>| {
                    ffi::silentpayments::recipient::label_create(
                        secp.ctx().as_ptr(),
                        label.as_mut_ptr(),
                        label_tweak32.as_mut_c_ptr(),
                        scan_seckey.as_c_ptr(),
                        m,
                    )
                },
                None,
            );

            if res == 1 {
                let label = Self(label.assume_init());
                let label_tweak = Scalar::from_be_bytes(label_tweak32)
                    .expect("label_create would have failed if scalar were out of range");
                Ok((label, label_tweak))
            } else {
                Err(LabelError::CreationFailure)
            }
        }
    }
}

impl CPtr for Label {
    type Target = ffi::silentpayments::recipient::Label;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

impl core::fmt::LowerHex for Label {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        for b in self.serialize() {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Label {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(self, f)
    }
}

impl core::str::FromStr for Label {
    type Err = LabelError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut res = [0u8; 33];
        match from_hex(s, &mut res) {
            Ok(33) => Label::parse(&res),
            _ => Err(LabelError::ParseFailure),
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Label {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&self.serialize()[..])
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
            use crate::serde_util::BytesVisitor;

            d.deserialize_bytes(BytesVisitor::new("a raw Silent Payment Label", |slice| {
                let bytes: &[u8; 33] = slice.try_into().map_err(|_| LabelError::ParseFailure)?;

                Self::parse(bytes)
            }))
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LabelError {}

impl core::fmt::Display for LabelError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        match self {
            LabelError::CreationFailure => {
                write!(f, "Failed to create the label and label tweak")
            }
            LabelError::ParseFailure => {
                write!(f, "Failed to parse the serialized label")
            }
        }
    }
}

/// Failed to create labeled spend pubkey.
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct LabeledSpendPubkeyCreationError;

/// Create Silent Payment labeled spend public key.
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
/// * `unlabeled_spend_pubkey` - the recipient's unlabeled spend [`PublicKey`].
/// * `label` - the recipient's [`Label`].
///
/// # Returns
/// The resulting labeled spend [`PublicKey`].
///
/// # Errors
/// * [`LabeledSpendPubkeyCreationError`] - if spend pubkey and label sum to zero (negligible probability for labels created according to BIP352).
pub fn create_labeled_spend_pubkey(
    unlabeled_spend_pubkey: &PublicKey,
    label: &Label,
) -> Result<PublicKey, LabeledSpendPubkeyCreationError> {
    unsafe {
        let mut pubkey = ffi::PublicKey::new();

        let res = crate::with_global_context(
            |secp: &Secp256k1<crate::AllPreallocated>| {
                ffi::silentpayments::recipient::create_labeled_spend_pubkey(
                    secp.ctx().as_ptr(),
                    &mut pubkey,
                    unlabeled_spend_pubkey.as_c_ptr(),
                    label.as_c_ptr(),
                )
            },
            None,
        );

        if res == 1 {
            let pubkey = PublicKey::from(pubkey);
            Ok(pubkey)
        } else {
            Err(LabeledSpendPubkeyCreationError)
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for LabeledSpendPubkeyCreationError {}

impl core::fmt::Display for LabeledSpendPubkeyCreationError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        write!(f, "Failed to create labeled spend pubkey")
    }
}

/// Struct to store Silent Payment prevouts summary data.
/// This structure does not contain secret data.
///
/// The internal representation is implementation-defined and not guaranteed to be stable across
/// platforms or versions of this crate. Do not serialize it or otherwise rely on its layout; it
/// can, however, be freely copied and moved.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrevoutsSummary(ffi::silentpayments::recipient::PrevoutsSummary);

/// PrevoutsSummary errors.
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PrevoutsSummaryError {
    /// Failed to create the prevouts summary.
    CreationFailure,
    /// No prevout public keys were provided.
    NoPubkeys,
}

impl PrevoutsSummary {
    /// Create [`PrevoutsSummary`] from prevout public keys and transaction inputs.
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
    /// for regular and one for x-only public keys, in order to avoid the need of
    /// users converting to a common public key format before calling this function.
    /// The resulting data can be used for scanning on the recipient side.
    ///
    /// # Arguments
    /// * `lexmin_outpoint` - serialized smallest outpoint (lexicographically)
    ///   from the transaction inputs.
    /// * `xonly_pubkeys` - slice of taproot x-only public keys (pass an empty
    ///   slice if no taproot inputs are used).
    /// * `plain_pubkeys` - slice of non-taproot public keys (pass an empty
    ///   slice if no non-taproot inputs are used).
    ///
    /// # Returns
    /// A [`PrevoutsSummary`] struct, containing the summed public keys and the input hash.
    ///
    /// # Errors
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

        let ffi_plain_pubkeys: vec::Vec<*const ffi::PublicKey> =
            plain_pubkeys.iter().map(|key| key.as_c_ptr()).collect();

        let (ffi_plain_pubkeys, n_plain_pubkeys) = if ffi_plain_pubkeys.is_empty() {
            (
                core::ptr::null::<*const *const ffi::PublicKey>() as *const *const ffi::PublicKey,
                0_usize,
            )
        } else {
            (ffi_plain_pubkeys.as_c_ptr(), ffi_plain_pubkeys.len())
        };

        let ffi_xonly_pubkeys: vec::Vec<*const ffi::XOnlyPublicKey> =
            xonly_pubkeys.iter().map(|key| key.as_c_ptr()).collect();

        let (ffi_xonly_pubkeys, n_xonly_pubkeys) = if ffi_xonly_pubkeys.is_empty() {
            (
                core::ptr::null::<*const *const ffi::XOnlyPublicKey>()
                    as *const *const ffi::XOnlyPublicKey,
                0_usize,
            )
        } else {
            (ffi_xonly_pubkeys.as_c_ptr(), ffi_xonly_pubkeys.len())
        };

        let mut prevouts_summary =
            core::mem::MaybeUninit::<ffi::silentpayments::recipient::PrevoutsSummary>::uninit();

        let res = crate::with_global_context(
            |secp: &Secp256k1<crate::AllPreallocated>| unsafe {
                ffi::silentpayments::recipient::prevouts_summary_create(
                    secp.ctx().as_ptr(),
                    prevouts_summary.as_mut_ptr(),
                    lexmin_outpoint.as_c_ptr(),
                    ffi_xonly_pubkeys,
                    n_xonly_pubkeys,
                    ffi_plain_pubkeys,
                    n_plain_pubkeys,
                )
            },
            None,
        );

        if res == 1 {
            Ok(unsafe { PrevoutsSummary(prevouts_summary.assume_init()) })
        } else {
            Err(PrevoutsSummaryError::CreationFailure)
        }
    }
}

impl CPtr for PrevoutsSummary {
    type Target = ffi::silentpayments::recipient::PrevoutsSummary;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

#[cfg(feature = "std")]
impl std::error::Error for PrevoutsSummaryError {}

impl core::fmt::Display for PrevoutsSummaryError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        match self {
            PrevoutsSummaryError::CreationFailure => {
                write!(f, "Failed to create the prevouts summary")
            }
            PrevoutsSummaryError::NoPubkeys => {
                write!(f, "No prevout public keys provided")
            }
        }
    }
}

/// Struct for holding a found output along with data needed to spend it later.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoundOutput(ffi::silentpayments::recipient::FoundOutput);

impl FoundOutput {
    /// The tweak needed to spend the output.
    pub fn tweak(self) -> Scalar {
        Scalar::from_be_bytes(self.0.tweak).expect(
            "scan_outputs would have failed before creating a FoundOutput with invalid tweak",
        )
    }

    /// The x-only public key for the taproot output.
    pub fn output(self) -> XOnlyPublicKey { self.0.output.into() }

    /// If this outputs was sent to a labeled address, returns the label used encoded as a group
    /// element [`Option::None`] otherwise.
    pub fn label(self) -> Option<Label> {
        if self.0.found_with_label != 0 {
            Some(Label(self.0.label))
        } else {
            None
        }
    }
}

impl core::fmt::Debug for FoundOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FoundOutput")
            .field("output", &self.output())
            .field("tweak", &"<hidden>")
            .field("label", &self.label())
            .finish()
    }
}

impl CPtr for FoundOutput {
    type Target = ffi::silentpayments::recipient::FoundOutput;

    /// Obtains a const pointer suitable for use with FFI functions.
    fn as_c_ptr(&self) -> *const Self::Target { &self.0 }

    /// Obtains a mutable pointer suitable for use with FFI functions.
    fn as_mut_c_ptr(&mut self) -> *mut Self::Target { &mut self.0 }
}

impl core::fmt::Display for FoundOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{}", self.output())
    }
}

/// Error while scanning Silent Payment outputs
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ScanningError {
    /// No transaction outputs were provided.
    NoTxOutputs,
    /// The transaction is not a valid Silent Payment transaction or the arguments are invalid.
    InvalidTransaction,
}

/// Scan for Silent Payment transaction outputs.
///
/// Given a [`PrevoutsSummary`] object, a recipient's scan [`SecretKey`] and spend [`PublicKey`],
/// and the relevant transaction outputs, scan for outputs belonging to the recipient and return
/// the tweak(s) needed for spending the output(s). An optional label lookup closure with signature
/// `FnMut(&'a [u8; 33]) -> Option<[u8; 32]>` can be passed if the recipient uses labels.
/// This allows for checking if a [`Label`] exists in the recipient's label cache and retrieving
/// the label tweak during scanning.
///
/// If used, the `label_lookup` closure is called with the serialized 33-byte candidate label
/// found during scanning and should return `Some(label_tweak)` with the corresponding 32-byte
/// label tweak if the label exists in the recipient's label cache, or [Option::None] otherwise.
///
/// For creating the labels cache, [`Label::create`] and [`Label::serialize`] can be used.
///
/// # Note:
/// Scanning is bounded to the [`crate::silentpayments::RECIPIENT_GROUP_LIMIT`] of 2323 Silent
/// Payment outputs per scan key specified by BIP 352 and may miss outputs if a transaction contains
/// more outputs for a single scan public key than this limit.
///
/// # Arguments
/// * `tx_outputs` -  a slice of references to the transactions x-only public keys.
/// * `scan_seckey` - the recipient's [`SecretKey`].
/// * `prevouts_summary` - a reference to the transaction [`PrevoutsSummary`].
/// * `unlabeled_spend_pubkey` - a reference to the recipient's unlabeled spend [`PublicKey`].
/// * `label_lookup` - a closure that wraps the label cache. This function takes a 33-byte
///   serialized [`Label`] as an argument and returns the 32-byte label tweak if it exists. Should
///   be [`Option::None`] if labels are not used.
///
/// # Returns
/// A vector of [`FoundOutput`]s.
///
/// # Errors
/// * [`ScanningError::NoTxOutputs`] - if `tx_outputs` is empty.
/// * [`ScanningError::InvalidTransaction`] - if the transaction is not a valid Silent Payment
///   transaction or the arguments are invalid.
pub fn scan_outputs<F>(
    tx_outputs: &[XOnlyPublicKey],
    scan_seckey: &SecretKey,
    prevouts_summary: &PrevoutsSummary,
    unlabeled_spend_pubkey: &PublicKey,
    label_lookup: Option<F>,
) -> Result<vec::Vec<FoundOutput>, ScanningError>
where
    F: for<'a> FnMut(&'a [u8; 33]) -> Option<[u8; 32]>,
{
    if tx_outputs.is_empty() {
        return Err(ScanningError::NoTxOutputs);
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
    let (label_lookup_fn, label_context_ptr): (ffi::silentpayments::recipient::LabelLookup, _) =
        match context.as_mut() {
            Some(ctx) =>
                (Some(safe_callback::<F>), ctx as *mut Context<F> as *const ffi::types::c_void),
            None => (None, core::ptr::null()),
        };

    let ffi_tx_output_refs: vec::Vec<*const ffi::XOnlyPublicKey> =
        tx_outputs.iter().map(|pubkey| pubkey.as_c_ptr()).collect();

    let mut ffi_found_outputs =
        vec![FoundOutput(ffi::silentpayments::recipient::FoundOutput::default()); tx_outputs.len()];
    let mut ffi_found_outputs_refs: vec::Vec<_> =
        ffi_found_outputs.iter_mut().map(|k| k.as_mut_c_ptr()).collect();
    let mut n_found_outputs: u32 = 0;

    let res = crate::with_global_context(
        |secp: &Secp256k1<crate::AllPreallocated>| unsafe {
            ffi::silentpayments::recipient::scan_outputs(
                secp.ctx().as_ptr(),
                ffi_found_outputs_refs.as_mut_c_ptr(),
                &mut n_found_outputs,
                ffi_tx_output_refs.as_c_ptr(),
                tx_outputs.len(),
                scan_seckey.as_c_ptr(),
                prevouts_summary.as_c_ptr(),
                unlabeled_spend_pubkey.as_c_ptr(),
                label_lookup_fn,
                label_context_ptr,
            )
        },
        None,
    );

    if res == 1 {
        let n_found_outputs_usize = core::convert::TryInto::<usize>::try_into(n_found_outputs)
            .expect("usize is at least 4 bytes wide");
        let found_outputs: vec::Vec<FoundOutput> =
            ffi_found_outputs.iter().take(n_found_outputs_usize).copied().collect();

        Ok(found_outputs)
    } else {
        Err(ScanningError::InvalidTransaction)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ScanningError {}

impl core::fmt::Display for ScanningError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        match self {
            ScanningError::NoTxOutputs => {
                write!(f, "No transaction outputs provided")
            }
            ScanningError::InvalidTransaction => {
                write!(f, "Failed while scanning Silent Payment outputs")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keypair;

    const OUTPOINT: [u8; 36] = [7u8; 36];

    fn test_prevouts_summary() -> PrevoutsSummary {
        let keypair = Keypair::from_secret_bytes([1u8; 32]).expect("deterministic, shouldn't fail");
        let (xonly_pubkey, _) = keypair.x_only_public_key();
        PrevoutsSummary::create(&OUTPOINT, &[xonly_pubkey], &[])
            .expect("deterministic, shouldn't fail")
    }

    #[test]
    fn prevouts_summary_create_no_pubkeys() {
        let res = PrevoutsSummary::create(&OUTPOINT, &[], &[]);
        assert!(matches!(res, Err(PrevoutsSummaryError::NoPubkeys)));
    }

    #[test]
    fn found_output_zero_tweak_is_none() {
        assert_eq!(FoundOutput::default().tweak(), Scalar::ZERO);
    }

    #[test]
    fn scan_outputs_empty_tx_outputs() {
        let summary = test_prevouts_summary();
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
        assert!(matches!(res, Err(ScanningError::NoTxOutputs)));
    }
}

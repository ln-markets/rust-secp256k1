// SPDX-License-Identifier: CC0-1.0

//! Provide all the binding functions and methods to be used from the perspective of the
//! silentpayments recipient.

use core::convert::Infallible;
use core::fmt;
use core::mem::MaybeUninit;

use crate::ffi::{self, silent_payments as ffi_sp, CPtr};
use crate::{PublicKey, Scalar, Secp256k1, SecretKey};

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

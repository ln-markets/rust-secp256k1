// SPDX-License-Identifier: CC0-1.0

use super::*;

extern "C" {
    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_sender_create_outputs"
    )]
    pub fn secp256k1_silentpayments_sender_create_outputs(
        ctx: *const Context,
        generated_outputs: *mut *mut XOnlyPublicKey,
        recipients: *mut *const Recipient,
        n_recipients: size_t,
        outpoint_smallest36: *const c_uchar,
        keypairs: *const *const Keypair,
        n_keypairs: size_t,
        seckeys: *const *const c_uchar,
        n_seckeys: size_t,
    ) -> c_int;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Recipient {
    scan_pubkey: PublicKey,
    spend_pubkey: PublicKey,
    index: size_t,
}

impl Recipient {
    /// Create a new recipient from a scan public key, a spend public key and an index.
    ///
    /// `index` must be set to the position of this recipient in the `recipients` array
    /// later passed to [`secp256k1_silentpayments_sender_create_outputs`].
    pub fn new(scan_pubkey: PublicKey, spend_pubkey: PublicKey, index: size_t) -> Self {
        Self { scan_pubkey, spend_pubkey, index }
    }
}

extern "C" {
    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_label_parse"
    )]
    pub fn secp256k1_silentpayments_recipient_label_parse(
        ctx: *const Context,
        label: *mut Label,
        in33: *const c_uchar,
    ) -> c_int;

    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_label_serialize"
    )]
    pub fn secp256k1_silentpayments_recipient_label_serialize(
        ctx: *const Context,
        out33: *mut c_uchar,
        label: *const Label,
    ) -> c_int;

    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_label_create"
    )]
    pub fn secp256k1_silentpayments_recipient_label_create(
        ctx: *const Context,
        label: *mut Label,
        label_tweak32: *mut c_uchar,
        scan_key32: *const c_uchar,
        m: u32,
    ) -> c_int;

    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_create_labeled_spend_pubkey"
    )]
    pub fn secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
        ctx: *const Context,
        labeled_spend_pubkey: *mut PublicKey,
        unlabeled_spend_pubkey: *const PublicKey,
        label: *const Label,
    ) -> c_int;
}
/// Size (in bytes) of the internal representation of label.
/// This structure include magic bytes ([0x27, 0x9d, 0x44, 0xba]) alongside the actual data.
pub const LABEL_SIZE: usize = 68;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label([c_uchar; LABEL_SIZE]);
impl_array_newtype!(Label, c_uchar, LABEL_SIZE);

impl core::fmt::Debug for Label {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "magic: {{")?;
        for magic_byte in &self.0[..3] {
            write!(f, "0x{magic_byte:02x}, ")?;
        }
        writeln!(f, "0x{:02x}}},", &self.0[3])?;
        write!(f, "x: 0x")?;
        for x_byte in &self.0[4..36] {
            write!(f, "{x_byte:02x}")?;
        }
        writeln!(f, ",")?;
        write!(f, "y: 0x")?;
        for y_byte in &self.0[36..LABEL_SIZE] {
            write!(f, "{y_byte:02x}")?;
        }
        Ok(())
    }
}

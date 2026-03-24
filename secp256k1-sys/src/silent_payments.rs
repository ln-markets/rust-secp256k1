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

    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_prevouts_summary_create"
    )]
    pub fn secp256k1_silentpayments_recipient_prevouts_summary_create(
        ctx: *const Context,
        prevouts_summary: *mut PrevoutsSummary,
        outpoint_smallest36: *const c_uchar,
        xonly_pubkeys: *const *const XOnlyPublicKey,
        n_xonly_pubkeys: size_t,
        plain_pubkeys: *const *const PublicKey,
        n_plain_pubkeys: size_t,
    ) -> c_int;

    #[cfg_attr(
        not(rust_secp_no_symbol_renaming),
        link_name = "rustsecp256k1_v0_14_silentpayments_recipient_scan_outputs"
    )]
    pub fn secp256k1_silentpayments_recipient_scan_outputs(
        ctx: *const Context,
        found_outputs: *mut *mut FoundOutput,
        n_found_outputs: *mut u32,
        tx_outputs: *const *const XOnlyPublicKey,
        n_tx_outputs: size_t,
        scan_key32: *const c_uchar,
        prevouts_summary: *const PrevoutsSummary,
        unlabeled_spend_pubkey: *const PublicKey,
        label_lookup: LabelLookup,
        label_context: *const c_void,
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

pub type LabelLookup =
    Option<unsafe extern "C" fn(*const c_uchar, *const c_void) -> *const c_uchar>;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoundOutput {
    pub output: XOnlyPublicKey,
    pub tweak: [c_uchar; 32],
    pub found_with_label: c_int,
    pub label: Label,
}

/// Size (in bytes) of the internal representation of the prevouts summary.
/// This structure include magic bytes ([0xa7, 0x1c, 0xd3, 0x5e]) alongside the actual data.
pub const PREVOUTS_SUMMARY_SIZE: usize = 101;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrevoutsSummary([c_uchar; PREVOUTS_SUMMARY_SIZE]);
impl_array_newtype!(PrevoutsSummary, c_uchar, PREVOUTS_SUMMARY_SIZE);

impl core::fmt::Debug for PrevoutsSummary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "magic: {{")?;
        for magic_byte in &self.0[..3] {
            write!(f, "0x{magic_byte:02x}, ")?;
        }
        writeln!(f, "0x{:02x}}},", self.0[3])?;
        writeln!(f, "flag: {},", self.0[4])?;
        write!(f, "x: 0x")?;
        for x_byte in &self.0[5..37] {
            write!(f, "{x_byte:02x}")?;
        }
        writeln!(f, ",")?;
        write!(f, "y: 0x")?;
        for y_byte in &self.0[37..69] {
            write!(f, "{y_byte:02x}")?;
        }
        if self.0[4] == 0 {
            writeln!(f, ",")?;
            write!(f, "hash: 0x")?;
            for scalar_byte in &self.0[69..PREVOUTS_SUMMARY_SIZE] {
                write!(f, "{scalar_byte:02x}")?;
            }
        }
        Ok(())
    }
}

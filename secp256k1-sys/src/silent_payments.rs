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

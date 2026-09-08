/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_SESSION_H
#define SECP256K1_MODULE_MUSIG_SESSION_H

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_musig.h"

#include "../../scalar.h"

typedef struct {
    int fin_nonce_parity;
    unsigned char fin_nonce[32];
    rust_sp_secp256k1_v0_1_scalar noncecoef;
    rust_sp_secp256k1_v0_1_scalar challenge;
    rust_sp_secp256k1_v0_1_scalar s_part;
} rust_sp_secp256k1_v0_1_musig_session_internal;

static int rust_sp_secp256k1_v0_1_musig_session_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_session_internal *session_i, const rust_sp_secp256k1_v0_1_musig_session *session);

#endif

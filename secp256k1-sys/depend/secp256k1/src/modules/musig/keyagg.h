/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_KEYAGG_H
#define SECP256K1_MODULE_MUSIG_KEYAGG_H

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_musig.h"

#include "../../group.h"
#include "../../scalar.h"

typedef struct {
    rust_sp_secp256k1_v0_1_ge pk;
    /* If there is no "second" public key, second_pk is set to the point at
     * infinity */
    rust_sp_secp256k1_v0_1_ge second_pk;
    unsigned char pks_hash[32];
    /* tweak is identical to value tacc[v] in the specification. */
    rust_sp_secp256k1_v0_1_scalar tweak;
    /* parity_acc corresponds to (1 - gacc[v])/2 in the spec. So if gacc[v] is
     * -1, parity_acc is 1. Otherwise, parity_acc is 0. */
    int parity_acc;
} rust_sp_secp256k1_v0_1_keyagg_cache_internal;

static int rust_sp_secp256k1_v0_1_keyagg_cache_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_keyagg_cache_internal *cache_i, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *cache);

static void rust_sp_secp256k1_v0_1_musig_keyaggcoef(const rust_sp_secp256k1_v0_1_hash_ctx *hash_ctx, rust_sp_secp256k1_v0_1_scalar *r, const rust_sp_secp256k1_v0_1_keyagg_cache_internal *cache_i, rust_sp_secp256k1_v0_1_ge *pk);

#endif

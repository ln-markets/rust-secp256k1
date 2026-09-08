/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECKEY_IMPL_H
#define SECP256K1_ECKEY_IMPL_H

#include "eckey.h"

#include "util.h"
#include "scalar.h"
#include "field.h"
#include "group.h"
#include "ecmult_gen.h"

static int rust_sp_secp256k1_v0_1_eckey_pubkey_parse(rust_sp_secp256k1_v0_1_ge *elem, const unsigned char *pub, size_t size) {
    if (size == 33 && (pub[0] == SECP256K1_TAG_PUBKEY_EVEN || pub[0] == SECP256K1_TAG_PUBKEY_ODD)) {
        rust_sp_secp256k1_v0_1_fe x;
        return rust_sp_secp256k1_v0_1_fe_set_b32_limit(&x, pub+1) && rust_sp_secp256k1_v0_1_ge_set_xo_var(elem, &x, pub[0] == SECP256K1_TAG_PUBKEY_ODD);
    } else if (size == 65 && (pub[0] == SECP256K1_TAG_PUBKEY_UNCOMPRESSED || pub[0] == SECP256K1_TAG_PUBKEY_HYBRID_EVEN || pub[0] == SECP256K1_TAG_PUBKEY_HYBRID_ODD)) {
        rust_sp_secp256k1_v0_1_fe x, y;
        if (!rust_sp_secp256k1_v0_1_fe_set_b32_limit(&x, pub+1) || !rust_sp_secp256k1_v0_1_fe_set_b32_limit(&y, pub+33)) {
            return 0;
        }
        rust_sp_secp256k1_v0_1_ge_set_xy(elem, &x, &y);
        if ((pub[0] == SECP256K1_TAG_PUBKEY_HYBRID_EVEN || pub[0] == SECP256K1_TAG_PUBKEY_HYBRID_ODD) &&
            rust_sp_secp256k1_v0_1_fe_is_odd(&y) != (pub[0] == SECP256K1_TAG_PUBKEY_HYBRID_ODD)) {
            return 0;
        }
        return rust_sp_secp256k1_v0_1_ge_is_valid_var(elem);
    } else {
        return 0;
    }
}

static void rust_sp_secp256k1_v0_1_eckey_pubkey_serialize33(rust_sp_secp256k1_v0_1_ge *elem, unsigned char *pub33) {
    VERIFY_CHECK(!rust_sp_secp256k1_v0_1_ge_is_infinity(elem));

    rust_sp_secp256k1_v0_1_fe_normalize_var(&elem->x);
    rust_sp_secp256k1_v0_1_fe_normalize_var(&elem->y);
    pub33[0] = rust_sp_secp256k1_v0_1_fe_is_odd(&elem->y) ? SECP256K1_TAG_PUBKEY_ODD : SECP256K1_TAG_PUBKEY_EVEN;
    rust_sp_secp256k1_v0_1_fe_get_b32(&pub33[1], &elem->x);
}

static void rust_sp_secp256k1_v0_1_eckey_pubkey_serialize65(rust_sp_secp256k1_v0_1_ge *elem, unsigned char *pub65) {
    VERIFY_CHECK(!rust_sp_secp256k1_v0_1_ge_is_infinity(elem));

    rust_sp_secp256k1_v0_1_fe_normalize_var(&elem->x);
    rust_sp_secp256k1_v0_1_fe_normalize_var(&elem->y);
    pub65[0] = SECP256K1_TAG_PUBKEY_UNCOMPRESSED;
    rust_sp_secp256k1_v0_1_fe_get_b32(&pub65[1], &elem->x);
    rust_sp_secp256k1_v0_1_fe_get_b32(&pub65[33], &elem->y);
}

static int rust_sp_secp256k1_v0_1_eckey_privkey_tweak_add(rust_sp_secp256k1_v0_1_scalar *key, const rust_sp_secp256k1_v0_1_scalar *tweak) {
    rust_sp_secp256k1_v0_1_scalar_add(key, key, tweak);
    return !rust_sp_secp256k1_v0_1_scalar_is_zero(key);
}

static int rust_sp_secp256k1_v0_1_eckey_pubkey_tweak_add(rust_sp_secp256k1_v0_1_ge *key, const rust_sp_secp256k1_v0_1_scalar *tweak) {
    rust_sp_secp256k1_v0_1_gej pt;
    rust_sp_secp256k1_v0_1_gej_set_ge(&pt, key);
    rust_sp_secp256k1_v0_1_ecmult(&pt, &pt, &rust_sp_secp256k1_v0_1_scalar_one, tweak);

    if (rust_sp_secp256k1_v0_1_gej_is_infinity(&pt)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_ge_set_gej(key, &pt);
    return 1;
}

static int rust_sp_secp256k1_v0_1_eckey_privkey_tweak_mul(rust_sp_secp256k1_v0_1_scalar *key, const rust_sp_secp256k1_v0_1_scalar *tweak) {
    int ret;
    ret = !rust_sp_secp256k1_v0_1_scalar_is_zero(tweak);

    rust_sp_secp256k1_v0_1_scalar_mul(key, key, tweak);
    return ret;
}

static int rust_sp_secp256k1_v0_1_eckey_pubkey_tweak_mul(rust_sp_secp256k1_v0_1_ge *key, const rust_sp_secp256k1_v0_1_scalar *tweak) {
    rust_sp_secp256k1_v0_1_gej pt;
    if (rust_sp_secp256k1_v0_1_scalar_is_zero(tweak)) {
        return 0;
    }

    rust_sp_secp256k1_v0_1_gej_set_ge(&pt, key);
    rust_sp_secp256k1_v0_1_ecmult(&pt, &pt, tweak, NULL);
    rust_sp_secp256k1_v0_1_ge_set_gej(key, &pt);
    return 1;
}

#endif /* SECP256K1_ECKEY_IMPL_H */

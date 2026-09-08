/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_RECOVERY_MAIN_H
#define SECP256K1_MODULE_RECOVERY_MAIN_H

#include "../../../include/secp256k1_recovery.h"

static void rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_scalar* r, rust_sp_secp256k1_v0_1_scalar* s, int* recid, const rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature* sig) {
    (void)ctx;
    if (sizeof(rust_sp_secp256k1_v0_1_scalar) == 32) {
        /* When the rust_sp_secp256k1_v0_1_scalar type is exactly 32 byte, use its
         * representation inside rust_sp_secp256k1_v0_1_ecdsa_signature, as conversion is very fast.
         * Note that rust_sp_secp256k1_v0_1_ecdsa_signature_save must use the same representation. */
        memcpy(r, &sig->data[0], 32);
        memcpy(s, &sig->data[32], 32);
    } else {
        rust_sp_secp256k1_v0_1_scalar_set_b32(r, &sig->data[0], NULL);
        rust_sp_secp256k1_v0_1_scalar_set_b32(s, &sig->data[32], NULL);
    }
    *recid = sig->data[64];
}

static void rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_save(rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature* sig, const rust_sp_secp256k1_v0_1_scalar* r, const rust_sp_secp256k1_v0_1_scalar* s, int recid) {
    if (sizeof(rust_sp_secp256k1_v0_1_scalar) == 32) {
        memcpy(&sig->data[0], r, 32);
        memcpy(&sig->data[32], s, 32);
    } else {
        rust_sp_secp256k1_v0_1_scalar_get_b32(&sig->data[0], r);
        rust_sp_secp256k1_v0_1_scalar_get_b32(&sig->data[32], s);
    }
    sig->data[64] = recid;
}

int rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_parse_compact(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature* sig, const unsigned char *input64, int recid) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input64 != NULL);
    ARG_CHECK(recid >= 0 && recid <= 3);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&r, &input64[0], &overflow);
    ret &= !overflow;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&s, &input64[32], &overflow);
    ret &= !overflow;
    if (ret) {
        rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_save(sig, &r, &s, recid);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_serialize_compact(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *output64, int *recid, const rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature* sig) {
    rust_sp_secp256k1_v0_1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output64 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(recid != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_load(ctx, &r, &s, recid, sig);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&output64[0], &r);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&output64[32], &s);
    return 1;
}

int rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_convert(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_signature* sig, const rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature* sigin) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(sigin != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, sigin);
    rust_sp_secp256k1_v0_1_ecdsa_signature_save(sig, &r, &s);
    return 1;
}

static int rust_sp_secp256k1_v0_1_ecdsa_sig_recover(const rust_sp_secp256k1_v0_1_scalar *sigr, const rust_sp_secp256k1_v0_1_scalar* sigs, rust_sp_secp256k1_v0_1_ge *pubkey, const rust_sp_secp256k1_v0_1_scalar *message, int recid) {
    unsigned char brx[32];
    rust_sp_secp256k1_v0_1_fe fx;
    rust_sp_secp256k1_v0_1_ge x;
    rust_sp_secp256k1_v0_1_gej xj;
    rust_sp_secp256k1_v0_1_scalar rn, u1, u2;
    rust_sp_secp256k1_v0_1_gej qj;
    int r;

    if (rust_sp_secp256k1_v0_1_scalar_is_zero(sigr) || rust_sp_secp256k1_v0_1_scalar_is_zero(sigs)) {
        return 0;
    }

    rust_sp_secp256k1_v0_1_scalar_get_b32(brx, sigr);
    r = rust_sp_secp256k1_v0_1_fe_set_b32_limit(&fx, brx);
    (void)r;
    VERIFY_CHECK(r); /* brx comes from a scalar, so is less than the order; certainly less than p */
    if (recid & 2) {
        if (rust_sp_secp256k1_v0_1_fe_cmp_var(&fx, &rust_sp_secp256k1_v0_1_ecdsa_const_p_minus_order) >= 0) {
            return 0;
        }
        rust_sp_secp256k1_v0_1_fe_add(&fx, &rust_sp_secp256k1_v0_1_ecdsa_const_order_as_fe);
    }
    if (!rust_sp_secp256k1_v0_1_ge_set_xo_var(&x, &fx, recid & 1)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_gej_set_ge(&xj, &x);
    rust_sp_secp256k1_v0_1_scalar_inverse_var(&rn, sigr);
    rust_sp_secp256k1_v0_1_scalar_mul(&u1, &rn, message);
    rust_sp_secp256k1_v0_1_scalar_negate(&u1, &u1);
    rust_sp_secp256k1_v0_1_scalar_mul(&u2, &rn, sigs);
    rust_sp_secp256k1_v0_1_ecmult(&qj, &xj, &u2, &u1);
    rust_sp_secp256k1_v0_1_ge_set_gej_var(pubkey, &qj);
    return !rust_sp_secp256k1_v0_1_gej_is_infinity(&qj);
}

int rust_sp_secp256k1_v0_1_ecdsa_sign_recoverable(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature *signature, const unsigned char *msghash32, const unsigned char *seckey, rust_sp_secp256k1_v0_1_nonce_function noncefp, const void* noncedata) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int ret, recid;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash32 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = rust_sp_secp256k1_v0_1_ecdsa_sign_inner(ctx, &r, &s, &recid, msghash32, seckey, noncefp, noncedata);
    rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_save(signature, &r, &s, recid);
    return ret;
}

int rust_sp_secp256k1_v0_1_ecdsa_recover(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubkey, const rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature *signature, const unsigned char *msghash32) {
    rust_sp_secp256k1_v0_1_ge q;
    rust_sp_secp256k1_v0_1_scalar r, s;
    rust_sp_secp256k1_v0_1_scalar m;
    int recid;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash32 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(pubkey != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, signature);
    VERIFY_CHECK(recid >= 0 && recid < 4);  /* should have been caught in parse_compact */
    rust_sp_secp256k1_v0_1_scalar_set_b32(&m, msghash32, NULL);
    if (rust_sp_secp256k1_v0_1_ecdsa_sig_recover(&r, &s, &q, &m, recid)) {
        rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &q);
        return 1;
    } else {
        memset(pubkey, 0, sizeof(*pubkey));
        return 0;
    }
}

#endif /* SECP256K1_MODULE_RECOVERY_MAIN_H */

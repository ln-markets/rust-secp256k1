/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_MUSIG_SESSION_IMPL_H
#define SECP256K1_MODULE_MUSIG_SESSION_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_musig.h"

#include "keyagg.h"
#include "session.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

/* Outputs 33 zero bytes if the given group element is the point at infinity and
 * otherwise outputs the compressed serialization */
static void rust_sp_secp256k1_v0_1_musig_ge_serialize_ext(unsigned char *out33, rust_sp_secp256k1_v0_1_ge* ge) {
    if (rust_sp_secp256k1_v0_1_ge_is_infinity(ge)) {
        memset(out33, 0, 33);
    } else {
        /* Serialize must succeed because the point is not at infinity */
        rust_sp_secp256k1_v0_1_eckey_pubkey_serialize33(ge, out33);
    }
}

/* Outputs the point at infinity if the given byte array is all zero, otherwise
 * attempts to parse compressed point serialization. */
static int rust_sp_secp256k1_v0_1_musig_ge_parse_ext(rust_sp_secp256k1_v0_1_ge* ge, const unsigned char *in33) {
    unsigned char zeros[33] = { 0 };

    if (rust_sp_secp256k1_v0_1_memcmp_var(in33, zeros, sizeof(zeros)) == 0) {
        rust_sp_secp256k1_v0_1_ge_set_infinity(ge);
        return 1;
    }
    if (!rust_sp_secp256k1_v0_1_eckey_pubkey_parse(ge, in33, 33)) {
        return 0;
    }
    return rust_sp_secp256k1_v0_1_ge_is_in_correct_subgroup(ge);
}

static const unsigned char rust_sp_secp256k1_v0_1_musig_secnonce_magic[4] = { 0x22, 0x0e, 0xdc, 0xf1 };

static void rust_sp_secp256k1_v0_1_musig_secnonce_save(rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, const rust_sp_secp256k1_v0_1_scalar *k, const rust_sp_secp256k1_v0_1_ge *pk) {
    memcpy(&secnonce->data[0], rust_sp_secp256k1_v0_1_musig_secnonce_magic, 4);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&secnonce->data[4], &k[0]);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&secnonce->data[36], &k[1]);
    rust_sp_secp256k1_v0_1_ge_to_bytes(&secnonce->data[68], pk);
}

static int rust_sp_secp256k1_v0_1_musig_secnonce_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_scalar *k, rust_sp_secp256k1_v0_1_ge *pk, const rust_sp_secp256k1_v0_1_musig_secnonce *secnonce) {
    int is_zero;
    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(&secnonce->data[0], rust_sp_secp256k1_v0_1_musig_secnonce_magic, 4) == 0);
    /* We make very sure that the nonce isn't invalidated by checking the values
     * in addition to the magic. */
    is_zero = rust_sp_secp256k1_v0_1_is_zero_array(&secnonce->data[4], 2 * 32);
    rust_sp_secp256k1_v0_1_declassify(ctx, &is_zero, sizeof(is_zero));
    ARG_CHECK(!is_zero);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&k[0], &secnonce->data[4], NULL);
    rust_sp_secp256k1_v0_1_scalar_set_b32(&k[1], &secnonce->data[36], NULL);
    rust_sp_secp256k1_v0_1_ge_from_bytes(pk, &secnonce->data[68]);
    return 1;
}

/* If flag is 1, invalidate the secnonce; if flag is 0, leave it.
 * Constant-time. Flag must be 0 or 1. */
static void rust_sp_secp256k1_v0_1_musig_secnonce_invalidate(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, int flag) {
    rust_sp_secp256k1_v0_1_memczero(secnonce->data, sizeof(secnonce->data), flag);
    /* The flag argument is usually classified. So, the line above makes the
     * magic and public key classified. However, we need both to be
     * declassified. Note that we don't declassify the entire object, because if
     * flag is 0, then k[0] and k[1] have not been zeroed. */
    rust_sp_secp256k1_v0_1_declassify(ctx, secnonce->data, sizeof(rust_sp_secp256k1_v0_1_musig_secnonce_magic));
    rust_sp_secp256k1_v0_1_declassify(ctx, &secnonce->data[68], 64);
}

static const unsigned char rust_sp_secp256k1_v0_1_musig_pubnonce_magic[4] = { 0xf5, 0x7a, 0x3d, 0xa0 };

/* Saves two group elements into a pubnonce. Requires that none of the provided
 * group elements is infinity. */
static void rust_sp_secp256k1_v0_1_musig_pubnonce_save(rust_sp_secp256k1_v0_1_musig_pubnonce* nonce, const rust_sp_secp256k1_v0_1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], rust_sp_secp256k1_v0_1_musig_pubnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_ge_to_bytes(nonce->data + 4+64*i, &ges[i]);
    }
}

/* Loads two group elements from a pubnonce. Returns 1 unless the nonce wasn't
 * properly initialized */
static int rust_sp_secp256k1_v0_1_musig_pubnonce_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ge* ges, const rust_sp_secp256k1_v0_1_musig_pubnonce* nonce) {
    int i;

    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(&nonce->data[0], rust_sp_secp256k1_v0_1_musig_pubnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_ge_from_bytes(&ges[i], nonce->data + 4 + 64*i);
    }
    return 1;
}

static const unsigned char rust_sp_secp256k1_v0_1_musig_aggnonce_magic[4] = { 0xa8, 0xb7, 0xe4, 0x67 };

static void rust_sp_secp256k1_v0_1_musig_aggnonce_save(rust_sp_secp256k1_v0_1_musig_aggnonce* nonce, const rust_sp_secp256k1_v0_1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], rust_sp_secp256k1_v0_1_musig_aggnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_ge_to_bytes_ext(&nonce->data[4 + 64*i], &ges[i]);
    }
}

static int rust_sp_secp256k1_v0_1_musig_aggnonce_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ge* ges, const rust_sp_secp256k1_v0_1_musig_aggnonce* nonce) {
    int i;

    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(&nonce->data[0], rust_sp_secp256k1_v0_1_musig_aggnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_ge_from_bytes_ext(&ges[i], &nonce->data[4 + 64*i]);
    }
    return 1;
}

static const unsigned char rust_sp_secp256k1_v0_1_musig_session_cache_magic[4] = { 0x9d, 0xed, 0xe9, 0x17 };

/* A session consists of
 * - 4 byte session cache magic
 * - 1 byte the parity of the final nonce
 * - 32 byte serialized x-only final nonce
 * - 32 byte nonce coefficient b
 * - 32 byte signature challenge hash e
 * - 32 byte scalar s that is added to the partial signatures of the signers
 */
static void rust_sp_secp256k1_v0_1_musig_session_save(rust_sp_secp256k1_v0_1_musig_session *session, const rust_sp_secp256k1_v0_1_musig_session_internal *session_i) {
    unsigned char *ptr = session->data;

    memcpy(ptr, rust_sp_secp256k1_v0_1_musig_session_cache_magic, 4);
    ptr += 4;
    *ptr = session_i->fin_nonce_parity;
    ptr += 1;
    memcpy(ptr, session_i->fin_nonce, 32);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_get_b32(ptr, &session_i->noncecoef);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_get_b32(ptr, &session_i->challenge);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_get_b32(ptr, &session_i->s_part);
}

static int rust_sp_secp256k1_v0_1_musig_session_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_session_internal *session_i, const rust_sp_secp256k1_v0_1_musig_session *session) {
    const unsigned char *ptr = session->data;

    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(ptr, rust_sp_secp256k1_v0_1_musig_session_cache_magic, 4) == 0);
    ptr += 4;
    session_i->fin_nonce_parity = *ptr;
    ptr += 1;
    memcpy(session_i->fin_nonce, ptr, 32);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&session_i->noncecoef, ptr, NULL);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&session_i->challenge, ptr, NULL);
    ptr += 32;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&session_i->s_part, ptr, NULL);
    return 1;
}

static const unsigned char rust_sp_secp256k1_v0_1_musig_partial_sig_magic[4] = { 0xeb, 0xfb, 0x1a, 0x32 };

static void rust_sp_secp256k1_v0_1_musig_partial_sig_save(rust_sp_secp256k1_v0_1_musig_partial_sig* sig, rust_sp_secp256k1_v0_1_scalar *s) {
    memcpy(&sig->data[0], rust_sp_secp256k1_v0_1_musig_partial_sig_magic, 4);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&sig->data[4], s);
}

static int rust_sp_secp256k1_v0_1_musig_partial_sig_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_scalar *s, const rust_sp_secp256k1_v0_1_musig_partial_sig* sig) {
    int overflow;

    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(&sig->data[0], rust_sp_secp256k1_v0_1_musig_partial_sig_magic, 4) == 0);
    rust_sp_secp256k1_v0_1_scalar_set_b32(s, &sig->data[4], &overflow);
    /* Parsed signatures can not overflow */
    VERIFY_CHECK(!overflow);
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_pubnonce_parse(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_pubnonce* nonce, const unsigned char *in66) {
    rust_sp_secp256k1_v0_1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in66 != NULL);

    for (i = 0; i < 2; i++) {
        if (!rust_sp_secp256k1_v0_1_eckey_pubkey_parse(&ges[i], &in66[33*i], 33)) {
            return 0;
        }
        if (!rust_sp_secp256k1_v0_1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    rust_sp_secp256k1_v0_1_musig_pubnonce_save(nonce, ges);
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_pubnonce_serialize(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *out66, const rust_sp_secp256k1_v0_1_musig_pubnonce* nonce) {
    rust_sp_secp256k1_v0_1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out66 != NULL);
    memset(out66, 0, 66);
    ARG_CHECK(nonce != NULL);

    if (!rust_sp_secp256k1_v0_1_musig_pubnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        /* serialize must succeed because the point was just loaded */
        rust_sp_secp256k1_v0_1_eckey_pubkey_serialize33(&ges[i], &out66[33*i]);
    }
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_aggnonce_parse(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_aggnonce* nonce, const unsigned char *in66) {
    rust_sp_secp256k1_v0_1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in66 != NULL);

    for (i = 0; i < 2; i++) {
        if (!rust_sp_secp256k1_v0_1_musig_ge_parse_ext(&ges[i], &in66[33*i])) {
            return 0;
        }
    }
    rust_sp_secp256k1_v0_1_musig_aggnonce_save(nonce, ges);
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_aggnonce_serialize(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *out66, const rust_sp_secp256k1_v0_1_musig_aggnonce* nonce) {
    rust_sp_secp256k1_v0_1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out66 != NULL);
    memset(out66, 0, 66);
    ARG_CHECK(nonce != NULL);

    if (!rust_sp_secp256k1_v0_1_musig_aggnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_musig_ge_serialize_ext(&out66[33*i], &ges[i]);
    }
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_partial_sig_parse(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_partial_sig* sig, const unsigned char *in32) {
    rust_sp_secp256k1_v0_1_scalar tmp;
    int overflow;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(in32 != NULL);

    /* Ensure that using the signature will fail if parsing fails (and the user
     * doesn't check the return value). */
    memset(sig, 0, sizeof(*sig));

    rust_sp_secp256k1_v0_1_scalar_set_b32(&tmp, in32, &overflow);
    if (overflow) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_musig_partial_sig_save(sig, &tmp);
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_partial_sig_serialize(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *out32, const rust_sp_secp256k1_v0_1_musig_partial_sig* sig) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_memcmp_var(&sig->data[0], rust_sp_secp256k1_v0_1_musig_partial_sig_magic, 4) == 0);

    memcpy(out32, &sig->data[4], 32);
    return 1;
}

/* Write optional inputs into the hash */
static void rust_sp_secp256k1_v0_1_nonce_function_musig_helper(const rust_sp_secp256k1_v0_1_hash_ctx *hash_ctx, rust_sp_secp256k1_v0_1_sha256 *sha, unsigned int prefix_size, const unsigned char *data, unsigned char len) {
    unsigned char zero[7] = { 0 };
    /* The spec requires length prefixes to be between 1 and 8 bytes
     * (inclusive) */
    VERIFY_CHECK(prefix_size >= 1 && prefix_size <= 8);
    /* Since the length of all input data fits in a byte, we can always pad the
     * length prefix with prefix_size - 1 zero bytes. */
    rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, sha, zero, prefix_size - 1);
    if (data != NULL) {
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, sha, &len, 1);
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, sha, data, len);
    } else {
        len = 0;
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, sha, &len, 1);
    }
}

/* Initializes SHA256 with fixed midstate. This midstate was computed by applying
 * SHA256 to SHA256("MuSig/aux")||SHA256("MuSig/aux"). */
static void rust_sp_secp256k1_v0_1_nonce_function_musig_sha256_tagged_aux(rust_sp_secp256k1_v0_1_sha256 *sha) {
    static const uint32_t midstate[8] = {
        0xa19e884bul, 0xf463fe7eul, 0x2f18f9a2ul, 0xbeb0f9fful,
        0x0f37e8b0ul, 0x06ebd26ful, 0xe3b243d2ul, 0x522fb150ul
    };
    rust_sp_secp256k1_v0_1_sha256_initialize_midstate(sha, 64, midstate);
}

/* Initializes SHA256 with fixed midstate. This midstate was computed by applying
 * SHA256 to SHA256("MuSig/nonce")||SHA256("MuSig/nonce"). */
static void rust_sp_secp256k1_v0_1_nonce_function_musig_sha256_tagged(rust_sp_secp256k1_v0_1_sha256 *sha) {
    static const uint32_t midstate[8] = {
        0x07101b64ul, 0x18003414ul, 0x0391bc43ul, 0x0e6258eeul,
        0x29d26b72ul, 0x8343937eul, 0xb7a0a4fbul, 0xff568a30ul
    };
    rust_sp_secp256k1_v0_1_sha256_initialize_midstate(sha, 64, midstate);
}

static void rust_sp_secp256k1_v0_1_nonce_function_musig(const rust_sp_secp256k1_v0_1_hash_ctx *hash_ctx, rust_sp_secp256k1_v0_1_scalar *k, const unsigned char *session_secrand, const unsigned char *msg32, const unsigned char *seckey32, const unsigned char *pk33, const unsigned char *agg_pk32, const unsigned char *extra_input32) {
    rust_sp_secp256k1_v0_1_sha256 sha;
    unsigned char rand[32];
    unsigned char i;
    unsigned char msg_present;

    if (seckey32 != NULL) {
        rust_sp_secp256k1_v0_1_nonce_function_musig_sha256_tagged_aux(&sha);
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, session_secrand, 32);
        rust_sp_secp256k1_v0_1_sha256_finalize(hash_ctx, &sha, rand);
        for (i = 0; i < 32; i++) {
            rand[i] ^= seckey32[i];
        }
    } else {
        memcpy(rand, session_secrand, sizeof(rand));
    }

    rust_sp_secp256k1_v0_1_nonce_function_musig_sha256_tagged(&sha);
    rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, rand, sizeof(rand));
    rust_sp_secp256k1_v0_1_nonce_function_musig_helper(hash_ctx, &sha, 1, pk33, 33);
    rust_sp_secp256k1_v0_1_nonce_function_musig_helper(hash_ctx, &sha, 1, agg_pk32, 32);
    msg_present = msg32 != NULL;
    rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, &msg_present, 1);
    if (msg_present) {
        rust_sp_secp256k1_v0_1_nonce_function_musig_helper(hash_ctx, &sha, 8, msg32, 32);
    }
    rust_sp_secp256k1_v0_1_nonce_function_musig_helper(hash_ctx, &sha, 4, extra_input32, 32);

    for (i = 0; i < 2; i++) {
        unsigned char buf[32];
        rust_sp_secp256k1_v0_1_sha256 sha_tmp = sha;
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha_tmp, &i, 1);
        rust_sp_secp256k1_v0_1_sha256_finalize(hash_ctx, &sha_tmp, buf);
        rust_sp_secp256k1_v0_1_scalar_set_b32(&k[i], buf, NULL);

        /* Attempt to erase secret data */
        rust_sp_secp256k1_v0_1_memclear_explicit(buf, sizeof(buf));
        rust_sp_secp256k1_v0_1_sha256_clear(&sha_tmp);
    }
    rust_sp_secp256k1_v0_1_memclear_explicit(rand, sizeof(rand));
    rust_sp_secp256k1_v0_1_sha256_clear(&sha);
}

static int rust_sp_secp256k1_v0_1_musig_nonce_gen_internal(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, rust_sp_secp256k1_v0_1_musig_pubnonce *pubnonce, const unsigned char *input_nonce, const unsigned char *seckey, const rust_sp_secp256k1_v0_1_pubkey *pubkey, const unsigned char *msg32, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input32) {
    rust_sp_secp256k1_v0_1_scalar k[2];
    rust_sp_secp256k1_v0_1_ge nonce_pts[2];
    rust_sp_secp256k1_v0_1_gej nonce_ptj[2];
    int i;
    unsigned char pk_ser[33];
    unsigned char aggpk_ser[32];
    unsigned char *aggpk_ser_ptr = NULL;
    rust_sp_secp256k1_v0_1_ge pk;
    int ret = 1;

    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    /* Check that the seckey is valid to be able to sign for it later. */
    if (seckey != NULL) {
        rust_sp_secp256k1_v0_1_scalar sk;
        ret &= rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sk, seckey);
        rust_sp_secp256k1_v0_1_scalar_clear(&sk);
    }

    if (keyagg_cache != NULL) {
        rust_sp_secp256k1_v0_1_keyagg_cache_internal cache_i;
        if (!rust_sp_secp256k1_v0_1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
            return 0;
        }
        /* The loaded point cache_i.pk can not be the point at infinity. */
        rust_sp_secp256k1_v0_1_fe_get_b32(aggpk_ser, &cache_i.pk.x);
        aggpk_ser_ptr = aggpk_ser;
    }
    if (!rust_sp_secp256k1_v0_1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    /* A pubkey cannot be the point at infinity */
    rust_sp_secp256k1_v0_1_eckey_pubkey_serialize33(&pk, pk_ser);

    rust_sp_secp256k1_v0_1_nonce_function_musig(rust_sp_secp256k1_v0_1_get_hash_context(ctx), k, input_nonce, msg32, seckey, pk_ser, aggpk_ser_ptr, extra_input32);
    VERIFY_CHECK(!rust_sp_secp256k1_v0_1_scalar_is_zero(&k[0]));
    VERIFY_CHECK(!rust_sp_secp256k1_v0_1_scalar_is_zero(&k[1]));
    rust_sp_secp256k1_v0_1_musig_secnonce_save(secnonce, k, &pk);
    rust_sp_secp256k1_v0_1_musig_secnonce_invalidate(ctx, secnonce, !ret);

    /* Compute pubnonce as two gejs */
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &nonce_ptj[i], &k[i]);
        rust_sp_secp256k1_v0_1_scalar_clear(&k[i]);
    }

    /* Batch convert to two public ges */
    rust_sp_secp256k1_v0_1_ge_set_all_gej(nonce_pts, nonce_ptj, 2);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_gej_clear(&nonce_ptj[i]);
    }

    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_declassify(ctx, &nonce_pts[i], sizeof(nonce_pts[i]));
    }
    /* None of the nonce_pts will be infinity because k != 0 with overwhelming
     * probability */
    rust_sp_secp256k1_v0_1_musig_pubnonce_save(pubnonce, nonce_pts);
    return ret;
}

int rust_sp_secp256k1_v0_1_musig_nonce_gen(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, rust_sp_secp256k1_v0_1_musig_pubnonce *pubnonce, unsigned char *session_secrand32, const unsigned char *seckey, const rust_sp_secp256k1_v0_1_pubkey *pubkey, const unsigned char *msg32, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input32) {
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(session_secrand32 != NULL);

    /* Check in constant time that the session_secrand32 is not 0 as a
     * defense-in-depth measure that may protect against a faulty RNG. */
    ret &= !rust_sp_secp256k1_v0_1_is_zero_array(session_secrand32, 32);

    /* We can declassify because branching on ret is only relevant when this
     * function called with an invalid session_secrand32 argument */
    rust_sp_secp256k1_v0_1_declassify(ctx, &ret, sizeof(ret));
    if (ret == 0) {
        rust_sp_secp256k1_v0_1_musig_secnonce_invalidate(ctx, secnonce, 1);
        return 0;
    }

    ret &= rust_sp_secp256k1_v0_1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, session_secrand32, seckey, pubkey, msg32, keyagg_cache, extra_input32);

    /* Set the session_secrand32 buffer to zero to prevent the caller from using
     * nonce_gen multiple times with the same buffer. */
    rust_sp_secp256k1_v0_1_memczero(session_secrand32, 32, ret);
    return ret;
}

int rust_sp_secp256k1_v0_1_musig_nonce_gen_counter(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, rust_sp_secp256k1_v0_1_musig_pubnonce *pubnonce, uint64_t nonrepeating_cnt, const rust_sp_secp256k1_v0_1_keypair *keypair, const unsigned char *msg32, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input32) {
    unsigned char buf[32] = { 0 };
    unsigned char seckey[32];
    rust_sp_secp256k1_v0_1_pubkey pubkey;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(keypair != NULL);

    rust_sp_secp256k1_v0_1_write_be64(buf, nonrepeating_cnt);
    /* keypair_sec and keypair_pub do not fail if the arguments are not NULL */
    ret = rust_sp_secp256k1_v0_1_keypair_sec(ctx, seckey, keypair);
    VERIFY_CHECK(ret);
    ret = rust_sp_secp256k1_v0_1_keypair_pub(ctx, &pubkey, keypair);
    VERIFY_CHECK(ret);
#ifndef VERIFY
    (void) ret;
#endif

    ret = rust_sp_secp256k1_v0_1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, buf, seckey, &pubkey, msg32, keyagg_cache, extra_input32);
    rust_sp_secp256k1_v0_1_memclear_explicit(seckey, sizeof(seckey));
    return ret;
}

static int rust_sp_secp256k1_v0_1_musig_sum_pubnonces(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_gej *summed_pubnonces, const rust_sp_secp256k1_v0_1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    size_t i;
    int j;

    rust_sp_secp256k1_v0_1_gej_set_infinity(&summed_pubnonces[0]);
    rust_sp_secp256k1_v0_1_gej_set_infinity(&summed_pubnonces[1]);

    for (i = 0; i < n_pubnonces; i++) {
        rust_sp_secp256k1_v0_1_ge nonce_pts[2];
        if (!rust_sp_secp256k1_v0_1_musig_pubnonce_load(ctx, nonce_pts, pubnonces[i])) {
            return 0;
        }
        for (j = 0; j < 2; j++) {
            rust_sp_secp256k1_v0_1_gej_add_ge_var(&summed_pubnonces[j], &summed_pubnonces[j], &nonce_pts[j], NULL);
        }
    }
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_nonce_agg(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_aggnonce  *aggnonce, const rust_sp_secp256k1_v0_1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    rust_sp_secp256k1_v0_1_gej aggnonce_ptsj[2];
    rust_sp_secp256k1_v0_1_ge aggnonce_pts[2];
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(pubnonces != NULL);
    ARG_CHECK(n_pubnonces > 0);
    for (i = 0; i < n_pubnonces; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
    }

    if (!rust_sp_secp256k1_v0_1_musig_sum_pubnonces(ctx, aggnonce_ptsj, pubnonces, n_pubnonces)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_ge_set_all_gej_var(aggnonce_pts, aggnonce_ptsj, 2);
    rust_sp_secp256k1_v0_1_musig_aggnonce_save(aggnonce, aggnonce_pts);
    return 1;
}

/* Initializes SHA256 with fixed midstate. This midstate was computed by applying
 * SHA256 to SHA256("MuSig/noncecoef")||SHA256("MuSig/noncecoef"). */
static void rust_sp_secp256k1_v0_1_musig_compute_noncehash_sha256_tagged(rust_sp_secp256k1_v0_1_sha256 *sha) {
    static const uint32_t midstate[8] = {
        0x2c7d5a45ul, 0x06bf7e53ul, 0x89be68a6ul, 0x971254c0ul,
        0x60ac12d2ul, 0x72846dcdul, 0x6c81212ful, 0xde7a2500ul
    };
    rust_sp_secp256k1_v0_1_sha256_initialize_midstate(sha, 64, midstate);
}

/* tagged_hash(aggnonce[0], aggnonce[1], agg_pk, msg) */
static void rust_sp_secp256k1_v0_1_musig_compute_noncehash(const rust_sp_secp256k1_v0_1_hash_ctx *hash_ctx, unsigned char *noncehash, rust_sp_secp256k1_v0_1_ge *aggnonce, const unsigned char *agg_pk32, const unsigned char *msg) {
    unsigned char buf[33];
    rust_sp_secp256k1_v0_1_sha256 sha;
    int i;

    rust_sp_secp256k1_v0_1_musig_compute_noncehash_sha256_tagged(&sha);
    for (i = 0; i < 2; i++) {
        rust_sp_secp256k1_v0_1_musig_ge_serialize_ext(buf, &aggnonce[i]);
        rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    }
    rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, agg_pk32, 32);
    rust_sp_secp256k1_v0_1_sha256_write(hash_ctx, &sha, msg, 32);
    rust_sp_secp256k1_v0_1_sha256_finalize(hash_ctx, &sha, noncehash);
}

/* out_nonce = nonce_pts[0] + b*nonce_pts[1] */
static void rust_sp_secp256k1_v0_1_effective_nonce(rust_sp_secp256k1_v0_1_gej *out_nonce, const rust_sp_secp256k1_v0_1_ge *nonce_pts, const rust_sp_secp256k1_v0_1_scalar *b) {
    rust_sp_secp256k1_v0_1_gej tmp;

    rust_sp_secp256k1_v0_1_gej_set_ge(&tmp, &nonce_pts[1]);
    rust_sp_secp256k1_v0_1_ecmult(out_nonce, &tmp, b, NULL);
    rust_sp_secp256k1_v0_1_gej_add_ge_var(out_nonce, out_nonce, &nonce_pts[0], NULL);
}

static void rust_sp_secp256k1_v0_1_musig_nonce_process_internal(const rust_sp_secp256k1_v0_1_context *ctx, int *fin_nonce_parity, unsigned char *fin_nonce, rust_sp_secp256k1_v0_1_scalar *b, rust_sp_secp256k1_v0_1_ge *aggnonce_pts, const unsigned char *agg_pk32, const unsigned char *msg) {
    unsigned char noncehash[32];
    rust_sp_secp256k1_v0_1_ge fin_nonce_pt;
    rust_sp_secp256k1_v0_1_gej fin_nonce_ptj;

    rust_sp_secp256k1_v0_1_musig_compute_noncehash(rust_sp_secp256k1_v0_1_get_hash_context(ctx), noncehash, aggnonce_pts, agg_pk32, msg);
    rust_sp_secp256k1_v0_1_scalar_set_b32(b, noncehash, NULL);
    /* fin_nonce = aggnonce_pts[0] + b*aggnonce_pts[1] */
    rust_sp_secp256k1_v0_1_effective_nonce(&fin_nonce_ptj, aggnonce_pts, b);
    rust_sp_secp256k1_v0_1_ge_set_gej(&fin_nonce_pt, &fin_nonce_ptj);
    if (rust_sp_secp256k1_v0_1_ge_is_infinity(&fin_nonce_pt)) {
        fin_nonce_pt = rust_sp_secp256k1_v0_1_ge_const_g;
    }
    /* fin_nonce_pt is not the point at infinity */
    rust_sp_secp256k1_v0_1_fe_normalize_var(&fin_nonce_pt.x);
    rust_sp_secp256k1_v0_1_fe_get_b32(fin_nonce, &fin_nonce_pt.x);
    rust_sp_secp256k1_v0_1_fe_normalize_var(&fin_nonce_pt.y);
    *fin_nonce_parity = rust_sp_secp256k1_v0_1_fe_is_odd(&fin_nonce_pt.y);
}

int rust_sp_secp256k1_v0_1_musig_nonce_process(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_session *session, const rust_sp_secp256k1_v0_1_musig_aggnonce  *aggnonce, const unsigned char *msg32, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache) {
    rust_sp_secp256k1_v0_1_keyagg_cache_internal cache_i;
    rust_sp_secp256k1_v0_1_ge aggnonce_pts[2];
    unsigned char fin_nonce[32];
    rust_sp_secp256k1_v0_1_musig_session_internal session_i;
    unsigned char agg_pk32[32];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(msg32 != NULL);
    ARG_CHECK(keyagg_cache != NULL);

    if (!rust_sp_secp256k1_v0_1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_fe_get_b32(agg_pk32, &cache_i.pk.x);

    if (!rust_sp_secp256k1_v0_1_musig_aggnonce_load(ctx, aggnonce_pts, aggnonce)) {
        return 0;
    }

    rust_sp_secp256k1_v0_1_musig_nonce_process_internal(ctx, &session_i.fin_nonce_parity, fin_nonce, &session_i.noncecoef, aggnonce_pts, agg_pk32, msg32);
    rust_sp_secp256k1_v0_1_schnorrsig_challenge(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &session_i.challenge, fin_nonce, msg32, 32, agg_pk32);

    /* If there is a tweak then set `challenge` times `tweak` to the `s`-part.*/
    rust_sp_secp256k1_v0_1_scalar_set_int(&session_i.s_part, 0);
    if (!rust_sp_secp256k1_v0_1_scalar_is_zero(&cache_i.tweak)) {
        rust_sp_secp256k1_v0_1_scalar e_tmp;
        rust_sp_secp256k1_v0_1_scalar_mul(&e_tmp, &session_i.challenge, &cache_i.tweak);
        if (rust_sp_secp256k1_v0_1_fe_is_odd(&cache_i.pk.y)) {
            rust_sp_secp256k1_v0_1_scalar_negate(&e_tmp, &e_tmp);
        }
        session_i.s_part = e_tmp;
    }
    memcpy(session_i.fin_nonce, fin_nonce, sizeof(session_i.fin_nonce));
    rust_sp_secp256k1_v0_1_musig_session_save(session, &session_i);
    return 1;
}

static void rust_sp_secp256k1_v0_1_musig_partial_sign_clear(rust_sp_secp256k1_v0_1_scalar *sk, rust_sp_secp256k1_v0_1_scalar *k) {
    rust_sp_secp256k1_v0_1_scalar_clear(sk);
    rust_sp_secp256k1_v0_1_scalar_clear(&k[0]);
    rust_sp_secp256k1_v0_1_scalar_clear(&k[1]);
}

int rust_sp_secp256k1_v0_1_musig_partial_sign(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_musig_partial_sig *partial_sig, rust_sp_secp256k1_v0_1_musig_secnonce *secnonce, const rust_sp_secp256k1_v0_1_keypair *keypair, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache, const rust_sp_secp256k1_v0_1_musig_session *session) {
    rust_sp_secp256k1_v0_1_scalar sk;
    rust_sp_secp256k1_v0_1_ge pk, keypair_pk;
    rust_sp_secp256k1_v0_1_scalar k[2];
    rust_sp_secp256k1_v0_1_scalar mu, s;
    rust_sp_secp256k1_v0_1_keyagg_cache_internal cache_i;
    rust_sp_secp256k1_v0_1_musig_session_internal session_i;
    int ret;

    VERIFY_CHECK(ctx != NULL);

    ARG_CHECK(secnonce != NULL);
    /* Fails if the magic doesn't match */
    ret = rust_sp_secp256k1_v0_1_musig_secnonce_load(ctx, k, &pk, secnonce);
    /* Set nonce to zero to avoid nonce reuse. This will cause subsequent calls
     * of this function to fail */
    rust_sp_secp256k1_v0_1_memzero_explicit(secnonce, sizeof(*secnonce));
    if (!ret) {
        rust_sp_secp256k1_v0_1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!rust_sp_secp256k1_v0_1_keypair_load(ctx, &sk, &keypair_pk, keypair)) {
        rust_sp_secp256k1_v0_1_musig_partial_sign_clear(&sk, k);
        return 0;
    }
    ARG_CHECK(rust_sp_secp256k1_v0_1_fe_equal(&pk.x, &keypair_pk.x)
              && rust_sp_secp256k1_v0_1_fe_equal(&pk.y, &keypair_pk.y));
    if (!rust_sp_secp256k1_v0_1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        rust_sp_secp256k1_v0_1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    /* Negate sk if rust_sp_secp256k1_v0_1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let d = g⋅gacc⋅d' mod n" in the
     * specification. */
    if ((rust_sp_secp256k1_v0_1_fe_is_odd(&cache_i.pk.y)
         != cache_i.parity_acc)) {
        rust_sp_secp256k1_v0_1_scalar_negate(&sk, &sk);
    }

    /* Multiply KeyAgg coefficient */
    rust_sp_secp256k1_v0_1_musig_keyaggcoef(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &mu, &cache_i, &pk);
    rust_sp_secp256k1_v0_1_scalar_mul(&sk, &sk, &mu);

    if (!rust_sp_secp256k1_v0_1_musig_session_load(ctx, &session_i, session)) {
        rust_sp_secp256k1_v0_1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    if (session_i.fin_nonce_parity) {
        rust_sp_secp256k1_v0_1_scalar_negate(&k[0], &k[0]);
        rust_sp_secp256k1_v0_1_scalar_negate(&k[1], &k[1]);
    }

    /* Sign */
    rust_sp_secp256k1_v0_1_scalar_mul(&s, &session_i.challenge, &sk);
    rust_sp_secp256k1_v0_1_scalar_mul(&k[1], &session_i.noncecoef, &k[1]);
    rust_sp_secp256k1_v0_1_scalar_add(&k[0], &k[0], &k[1]);
    rust_sp_secp256k1_v0_1_scalar_add(&s, &s, &k[0]);
    rust_sp_secp256k1_v0_1_musig_partial_sig_save(partial_sig, &s);
    rust_sp_secp256k1_v0_1_musig_partial_sign_clear(&sk, k);
    return 1;
}

int rust_sp_secp256k1_v0_1_musig_partial_sig_verify(const rust_sp_secp256k1_v0_1_context* ctx, const rust_sp_secp256k1_v0_1_musig_partial_sig *partial_sig, const rust_sp_secp256k1_v0_1_musig_pubnonce *pubnonce, const rust_sp_secp256k1_v0_1_pubkey *pubkey, const rust_sp_secp256k1_v0_1_musig_keyagg_cache *keyagg_cache, const rust_sp_secp256k1_v0_1_musig_session *session) {
    rust_sp_secp256k1_v0_1_keyagg_cache_internal cache_i;
    rust_sp_secp256k1_v0_1_musig_session_internal session_i;
    rust_sp_secp256k1_v0_1_scalar mu, e, s;
    rust_sp_secp256k1_v0_1_gej pkj;
    rust_sp_secp256k1_v0_1_ge nonce_pts[2];
    rust_sp_secp256k1_v0_1_gej rj;
    rust_sp_secp256k1_v0_1_gej tmp;
    rust_sp_secp256k1_v0_1_ge pkp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(pubnonce != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!rust_sp_secp256k1_v0_1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    if (!rust_sp_secp256k1_v0_1_musig_pubnonce_load(ctx, nonce_pts, pubnonce)) {
        return 0;
    }
    /* Compute "effective" nonce rj = nonce_pts[0] + b*nonce_pts[1] */
    /* TODO: use multiexp to compute -s*G + e*mu*pubkey + nonce_pts[0] + b*nonce_pts[1] */
    rust_sp_secp256k1_v0_1_effective_nonce(&rj, nonce_pts, &session_i.noncecoef);

    if (!rust_sp_secp256k1_v0_1_pubkey_load(ctx, &pkp, pubkey)) {
        return 0;
    }
    if (!rust_sp_secp256k1_v0_1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    /* Multiplying the challenge by the KeyAgg coefficient is equivalent
     * to multiplying the signer's public key by the coefficient, except
     * much easier to do. */
    rust_sp_secp256k1_v0_1_musig_keyaggcoef(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &mu, &cache_i, &pkp);
    rust_sp_secp256k1_v0_1_scalar_mul(&e, &session_i.challenge, &mu);

    /* Negate e if rust_sp_secp256k1_v0_1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let g' = g⋅gacc mod n" and the multiplication "g'⋅e"
     * in the specification. */
    if (rust_sp_secp256k1_v0_1_fe_is_odd(&cache_i.pk.y)
            != cache_i.parity_acc) {
        rust_sp_secp256k1_v0_1_scalar_negate(&e, &e);
    }

    if (!rust_sp_secp256k1_v0_1_musig_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }
    /* Compute -s*G + e*pkj + rj (e already includes the keyagg coefficient mu) */
    rust_sp_secp256k1_v0_1_scalar_negate(&s, &s);
    rust_sp_secp256k1_v0_1_gej_set_ge(&pkj, &pkp);
    rust_sp_secp256k1_v0_1_ecmult(&tmp, &pkj, &e, &s);
    if (session_i.fin_nonce_parity) {
        rust_sp_secp256k1_v0_1_gej_neg(&rj, &rj);
    }
    rust_sp_secp256k1_v0_1_gej_add_var(&tmp, &tmp, &rj, NULL);

    return rust_sp_secp256k1_v0_1_gej_is_infinity(&tmp);
}

int rust_sp_secp256k1_v0_1_musig_partial_sig_agg(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *sig64, const rust_sp_secp256k1_v0_1_musig_session *session, const rust_sp_secp256k1_v0_1_musig_partial_sig * const* partial_sigs, size_t n_sigs) {
    size_t i;
    rust_sp_secp256k1_v0_1_musig_session_internal session_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig64 != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(partial_sigs != NULL);
    ARG_CHECK(n_sigs > 0);
    for (i = 0; i < n_sigs; i++) {
        ARG_CHECK(partial_sigs[i] != NULL);
    }

    if (!rust_sp_secp256k1_v0_1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }
    for (i = 0; i < n_sigs; i++) {
        rust_sp_secp256k1_v0_1_scalar term;
        if (!rust_sp_secp256k1_v0_1_musig_partial_sig_load(ctx, &term, partial_sigs[i])) {
            return 0;
        }
        rust_sp_secp256k1_v0_1_scalar_add(&session_i.s_part, &session_i.s_part, &term);
    }
    rust_sp_secp256k1_v0_1_scalar_get_b32(&sig64[32], &session_i.s_part);
    memcpy(&sig64[0], session_i.fin_nonce, 32);
    return 1;
}

#endif

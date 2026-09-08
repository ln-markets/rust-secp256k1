/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* This is a C project. It should not be compiled with a C++ compiler,
 * and we error out if we detect one.
 *
 * We still want to be able to test the project with a C++ compiler
 * because it is still good to know if this will lead to real trouble, so
 * there is a possibility to override the check. But be warned that
 * compiling with a C++ compiler is not supported. */
#if defined(__cplusplus) && !defined(SECP256K1_CPLUSPLUS_TEST_OVERRIDE)
#error Trying to compile a C project with a C++ compiler.
#endif

#define SECP256K1_BUILD

#include "../include/secp256k1.h"
#include "../include/secp256k1_preallocated.h"

#include "assumptions.h"
#include "checkmem.h"
#include "util.h"

#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"
#include "ecmult_const_impl.h"
#include "ecmult_gen_impl.h"
#include "ecdsa_impl.h"
#include "eckey_impl.h"
#include "hash_impl.h"
#include "int128_impl.h"
#include "scratch_impl.h"
#include "selftest.h"
#include "hsort_impl.h"

#ifdef SECP256K1_NO_BUILD
# error "secp256k1.h processed without SECP256K1_BUILD defined while building secp256k1.c"
#endif

#define ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        rust_sp_secp256k1_v0_1_callback_call(&ctx->illegal_callback, #cond); \
        return 0; \
    } \
} while(0)

#define ARG_CHECK_VOID(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        rust_sp_secp256k1_v0_1_callback_call(&ctx->illegal_callback, #cond); \
        return; \
    } \
} while(0)

/* Note that whenever you change the context struct, you must also change the
 * context_eq function. */
struct rust_sp_secp256k1_v0_1_context_struct {
    rust_sp_secp256k1_v0_1_ecmult_gen_context ecmult_gen_ctx;
    rust_sp_secp256k1_v0_1_hash_ctx hash_ctx;
    rust_sp_secp256k1_v0_1_callback illegal_callback;
    rust_sp_secp256k1_v0_1_callback error_callback;
    int declassify;
};

static const rust_sp_secp256k1_v0_1_context rust_sp_secp256k1_v0_1_context_static_ = {
    { 0 },
    { rust_sp_secp256k1_v0_1_sha256_transform },
    { rust_sp_secp256k1_v0_1_default_illegal_callback_fn, 0 },
    { rust_sp_secp256k1_v0_1_default_error_callback_fn, 0 },
    0
};
const rust_sp_secp256k1_v0_1_context * const rust_sp_secp256k1_v0_1_context_static = &rust_sp_secp256k1_v0_1_context_static_;

/* Helper function that determines if a context is proper, i.e., is not the static context or a copy thereof.
 *
 * This is intended for "context" functions such as rust_sp_secp256k1_v0_1_context_clone. Functions that need specific
 * features of a context should still check for these features directly. For example, a function that needs
 * ecmult_gen should directly check for the existence of the ecmult_gen context. */
static int rust_sp_secp256k1_v0_1_context_is_proper(const rust_sp_secp256k1_v0_1_context* ctx) {
    return rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx);
}

void rust_sp_secp256k1_v0_1_selftest(void) {
    if (!rust_sp_secp256k1_v0_1_selftest_passes()) {
        rust_sp_secp256k1_v0_1_callback_call(&default_error_callback, "self test failed");
    }
}

size_t rust_sp_secp256k1_v0_1_context_preallocated_size(unsigned int flags) {
    size_t ret = sizeof(rust_sp_secp256k1_v0_1_context);
    /* A return value of 0 is reserved as an indicator for errors when we call this function internally. */
    VERIFY_CHECK(ret != 0);

    if (EXPECT((flags & SECP256K1_FLAGS_TYPE_MASK) != SECP256K1_FLAGS_TYPE_CONTEXT, 0)) {
            rust_sp_secp256k1_v0_1_callback_call(&default_illegal_callback,
                                    "Invalid flags");
            return 0;
    }

    if (EXPECT(!SECP256K1_CHECKMEM_RUNNING() && (flags & SECP256K1_FLAGS_BIT_CONTEXT_DECLASSIFY), 0)) {
            rust_sp_secp256k1_v0_1_callback_call(&default_illegal_callback,
                                    "Declassify flag requires running with memory checking");
            return 0;
    }

    return ret;
}

size_t rust_sp_secp256k1_v0_1_context_preallocated_clone_size(const rust_sp_secp256k1_v0_1_context* ctx) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_context_is_proper(ctx));
    return sizeof(rust_sp_secp256k1_v0_1_context);
}

rust_sp_secp256k1_v0_1_context* rust_sp_secp256k1_v0_1_context_preallocated_create(void* prealloc, unsigned int flags) {
    size_t prealloc_size;
    rust_sp_secp256k1_v0_1_context* ret;

    rust_sp_secp256k1_v0_1_selftest();

    prealloc_size = rust_sp_secp256k1_v0_1_context_preallocated_size(flags);
    if (prealloc_size == 0) {
        return NULL;
    }
    VERIFY_CHECK(prealloc != NULL);
    ret = (rust_sp_secp256k1_v0_1_context*)prealloc;
    ret->illegal_callback = default_illegal_callback;
    ret->error_callback = default_error_callback;
    rust_sp_secp256k1_v0_1_hash_ctx_init(&ret->hash_ctx);

    /* Flags have been checked by rust_sp_secp256k1_v0_1_context_preallocated_size. */
    VERIFY_CHECK((flags & SECP256K1_FLAGS_TYPE_MASK) == SECP256K1_FLAGS_TYPE_CONTEXT);
    rust_sp_secp256k1_v0_1_ecmult_gen_context_build(&ret->ecmult_gen_ctx, &ret->hash_ctx);
    ret->declassify = !!(flags & SECP256K1_FLAGS_BIT_CONTEXT_DECLASSIFY);

    return ret;
}

rust_sp_secp256k1_v0_1_context* rust_sp_secp256k1_v0_1_context_preallocated_clone(const rust_sp_secp256k1_v0_1_context* ctx, void* prealloc) {
    rust_sp_secp256k1_v0_1_context* ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prealloc != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_context_is_proper(ctx));

    ret = (rust_sp_secp256k1_v0_1_context*)prealloc;
    *ret = *ctx;
    return ret;
}

void rust_sp_secp256k1_v0_1_context_preallocated_destroy(rust_sp_secp256k1_v0_1_context* ctx) {
    ARG_CHECK_VOID(ctx == NULL || rust_sp_secp256k1_v0_1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    rust_sp_secp256k1_v0_1_ecmult_gen_context_clear(&ctx->ecmult_gen_ctx);
}

void rust_sp_secp256k1_v0_1_context_set_illegal_callback(rust_sp_secp256k1_v0_1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking rust_sp_secp256k1_v0_1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != rust_sp_secp256k1_v0_1_context_static);
    if (fun == NULL) {
        fun = rust_sp_secp256k1_v0_1_default_illegal_callback_fn;
    }
    ctx->illegal_callback.fn = fun;
    ctx->illegal_callback.data = data;
}

void rust_sp_secp256k1_v0_1_context_set_error_callback(rust_sp_secp256k1_v0_1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking rust_sp_secp256k1_v0_1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != rust_sp_secp256k1_v0_1_context_static);
    if (fun == NULL) {
        fun = rust_sp_secp256k1_v0_1_default_error_callback_fn;
    }
    ctx->error_callback.fn = fun;
    ctx->error_callback.data = data;
}

void rust_sp_secp256k1_v0_1_context_set_sha256_compression(rust_sp_secp256k1_v0_1_context *ctx, rust_sp_secp256k1_v0_1_sha256_compression_function fn_compression) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(rust_sp_secp256k1_v0_1_context_is_proper(ctx));
    if (!fn_compression) { /* Reset hash context */
        rust_sp_secp256k1_v0_1_hash_ctx_init(&ctx->hash_ctx);
        return;
    }
    /* Check and set */
    ARG_CHECK_VOID(rust_sp_secp256k1_v0_1_selftest_sha256(fn_compression));
    ctx->hash_ctx.fn_sha256_compression = fn_compression;
}

static SECP256K1_INLINE const rust_sp_secp256k1_v0_1_hash_ctx* rust_sp_secp256k1_v0_1_get_hash_context(const rust_sp_secp256k1_v0_1_context *ctx) {
    return &ctx->hash_ctx;
}

/* Mark memory as no-longer-secret for the purpose of analysing constant-time behaviour
 *  of the software.
 */
static SECP256K1_INLINE void rust_sp_secp256k1_v0_1_declassify(const rust_sp_secp256k1_v0_1_context* ctx, const void *p, size_t len) {
    if (EXPECT(ctx->declassify, 0)) SECP256K1_CHECKMEM_DEFINE(p, len);
}

static int rust_sp_secp256k1_v0_1_pubkey_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ge* ge, const rust_sp_secp256k1_v0_1_pubkey* pubkey) {
    rust_sp_secp256k1_v0_1_ge_from_bytes(ge, pubkey->data);
    ARG_CHECK(!rust_sp_secp256k1_v0_1_fe_is_zero(&ge->x));
    return 1;
}

static void rust_sp_secp256k1_v0_1_pubkey_save(rust_sp_secp256k1_v0_1_pubkey* pubkey, rust_sp_secp256k1_v0_1_ge* ge) {
    rust_sp_secp256k1_v0_1_ge_to_bytes(pubkey->data, ge);
}

int rust_sp_secp256k1_v0_1_ec_pubkey_parse(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey* pubkey, const unsigned char *input, size_t inputlen) {
    rust_sp_secp256k1_v0_1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input != NULL);
    if (!rust_sp_secp256k1_v0_1_eckey_pubkey_parse(&Q, input, inputlen)) {
        return 0;
    }
    if (!rust_sp_secp256k1_v0_1_ge_is_in_correct_subgroup(&Q)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &Q);
    rust_sp_secp256k1_v0_1_ge_clear(&Q);
    return 1;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_serialize(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *output, size_t *outputlen, const rust_sp_secp256k1_v0_1_pubkey* pubkey, unsigned int flags) {
    rust_sp_secp256k1_v0_1_ge Q;
    size_t len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(*outputlen >= ((flags & SECP256K1_FLAGS_BIT_COMPRESSION) ? 33u : 65u));
    len = *outputlen;
    *outputlen = 0;
    ARG_CHECK(output != NULL);
    memset(output, 0, len);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK((flags & SECP256K1_FLAGS_TYPE_MASK) == SECP256K1_FLAGS_TYPE_COMPRESSION);
    if (rust_sp_secp256k1_v0_1_pubkey_load(ctx, &Q, pubkey)) {
        if (flags & SECP256K1_FLAGS_BIT_COMPRESSION) {
            rust_sp_secp256k1_v0_1_eckey_pubkey_serialize33(&Q, output);
            *outputlen = 33;
        } else {
            rust_sp_secp256k1_v0_1_eckey_pubkey_serialize65(&Q, output);
            *outputlen = 65;
        }
        return 1;
    }
    return 0;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_cmp(const rust_sp_secp256k1_v0_1_context* ctx, const rust_sp_secp256k1_v0_1_pubkey* pubkey0, const rust_sp_secp256k1_v0_1_pubkey* pubkey1) {
    unsigned char out[2][33];
    const rust_sp_secp256k1_v0_1_pubkey* pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pubkey0; pk[1] = pubkey1;
    for (i = 0; i < 2; i++) {
        size_t out_size = sizeof(out[i]);
        /* If the public key is NULL or invalid, ec_pubkey_serialize will call
         * the illegal_callback and return 0. In that case we will serialize the
         * key as all zeros which is less than any valid public key. This
         * results in consistent comparisons even if NULL or invalid pubkeys are
         * involved and prevents edge cases such as sorting algorithms that use
         * this function and do not terminate as a result. */
        if (!rust_sp_secp256k1_v0_1_ec_pubkey_serialize(ctx, out[i], &out_size, pk[i], SECP256K1_EC_COMPRESSED)) {
            /* Note that ec_pubkey_serialize should already set the output to
             * zero in that case, but it's not guaranteed by the API, we can't
             * test it and writing a VERIFY_CHECK is more complex than
             * explicitly memsetting (again). */
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return rust_sp_secp256k1_v0_1_memcmp_var(out[0], out[1], sizeof(out[0]));
}

static int rust_sp_secp256k1_v0_1_ec_pubkey_sort_cmp(const void* pk1, const void* pk2, void *ctx) {
    return rust_sp_secp256k1_v0_1_ec_pubkey_cmp((rust_sp_secp256k1_v0_1_context *)ctx,
                                     *(rust_sp_secp256k1_v0_1_pubkey **)pk1,
                                     *(rust_sp_secp256k1_v0_1_pubkey **)pk2);
}

int rust_sp_secp256k1_v0_1_ec_pubkey_sort(const rust_sp_secp256k1_v0_1_context* ctx, const rust_sp_secp256k1_v0_1_pubkey **pubkeys, size_t n_pubkeys) {
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    /* Casting away const is fine because neither rust_sp_secp256k1_v0_1_hsort nor
     * rust_sp_secp256k1_v0_1_ec_pubkey_sort_cmp modify the data pointed to by the cmp_data
     * argument. */
    rust_sp_secp256k1_v0_1_hsort(pubkeys, n_pubkeys, sizeof(*pubkeys), rust_sp_secp256k1_v0_1_ec_pubkey_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif

    return 1;
}

static void rust_sp_secp256k1_v0_1_ecdsa_signature_load(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_scalar* r, rust_sp_secp256k1_v0_1_scalar* s, const rust_sp_secp256k1_v0_1_ecdsa_signature* sig) {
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
}

static void rust_sp_secp256k1_v0_1_ecdsa_signature_save(rust_sp_secp256k1_v0_1_ecdsa_signature* sig, const rust_sp_secp256k1_v0_1_scalar* r, const rust_sp_secp256k1_v0_1_scalar* s) {
    if (sizeof(rust_sp_secp256k1_v0_1_scalar) == 32) {
        memcpy(&sig->data[0], r, 32);
        memcpy(&sig->data[32], s, 32);
    } else {
        rust_sp_secp256k1_v0_1_scalar_get_b32(&sig->data[0], r);
        rust_sp_secp256k1_v0_1_scalar_get_b32(&sig->data[32], s);
    }
}

int rust_sp_secp256k1_v0_1_ecdsa_signature_parse_der(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_signature* sig, const unsigned char *input, size_t inputlen) {
    rust_sp_secp256k1_v0_1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    if (rust_sp_secp256k1_v0_1_ecdsa_sig_parse(&r, &s, input, inputlen)) {
        rust_sp_secp256k1_v0_1_ecdsa_signature_save(sig, &r, &s);
        return 1;
    } else {
        memset(sig, 0, sizeof(*sig));
        return 0;
    }
}

int rust_sp_secp256k1_v0_1_ecdsa_signature_parse_compact(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_signature* sig, const unsigned char *input64) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input64 != NULL);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&r, &input64[0], &overflow);
    ret &= !overflow;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&s, &input64[32], &overflow);
    ret &= !overflow;
    if (ret) {
        rust_sp_secp256k1_v0_1_ecdsa_signature_save(sig, &r, &s);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int rust_sp_secp256k1_v0_1_ecdsa_signature_serialize_der(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *output, size_t *outputlen, const rust_sp_secp256k1_v0_1_ecdsa_signature* sig) {
    rust_sp_secp256k1_v0_1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(sig != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_signature_load(ctx, &r, &s, sig);
    return rust_sp_secp256k1_v0_1_ecdsa_sig_serialize(output, outputlen, &r, &s);
}

int rust_sp_secp256k1_v0_1_ecdsa_signature_serialize_compact(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *output64, const rust_sp_secp256k1_v0_1_ecdsa_signature* sig) {
    rust_sp_secp256k1_v0_1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output64 != NULL);
    ARG_CHECK(sig != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_signature_load(ctx, &r, &s, sig);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&output64[0], &r);
    rust_sp_secp256k1_v0_1_scalar_get_b32(&output64[32], &s);
    return 1;
}

int rust_sp_secp256k1_v0_1_ecdsa_signature_normalize(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_signature *sigout, const rust_sp_secp256k1_v0_1_ecdsa_signature *sigin) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigin != NULL);

    rust_sp_secp256k1_v0_1_ecdsa_signature_load(ctx, &r, &s, sigin);
    ret = rust_sp_secp256k1_v0_1_scalar_is_high(&s);
    if (sigout != NULL) {
        if (ret) {
            rust_sp_secp256k1_v0_1_scalar_negate(&s, &s);
        }
        rust_sp_secp256k1_v0_1_ecdsa_signature_save(sigout, &r, &s);
    }

    return ret;
}

int rust_sp_secp256k1_v0_1_ecdsa_verify(const rust_sp_secp256k1_v0_1_context* ctx, const rust_sp_secp256k1_v0_1_ecdsa_signature *sig, const unsigned char *msghash32, const rust_sp_secp256k1_v0_1_pubkey *pubkey) {
    rust_sp_secp256k1_v0_1_ge q;
    rust_sp_secp256k1_v0_1_scalar r, s;
    rust_sp_secp256k1_v0_1_scalar m;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash32 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(pubkey != NULL);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&m, msghash32, NULL);
    rust_sp_secp256k1_v0_1_ecdsa_signature_load(ctx, &r, &s, sig);
    return (!rust_sp_secp256k1_v0_1_scalar_is_high(&s) &&
            rust_sp_secp256k1_v0_1_pubkey_load(ctx, &q, pubkey) &&
            rust_sp_secp256k1_v0_1_ecdsa_sig_verify(&r, &s, &q, &m));
}

static SECP256K1_INLINE void buffer_append(unsigned char *buf, unsigned int *offset, const void *data, unsigned int len) {
    memcpy(buf + *offset, data, len);
    *offset += len;
}

static int nonce_function_rfc6979_impl(const rust_sp_secp256k1_v0_1_hash_ctx *hash_ctx, unsigned char *nonce32, const unsigned char *msg32, const unsigned char *key32, const unsigned char *algo16, void *data, unsigned int counter) {
   unsigned char keydata[112];
   unsigned int offset = 0;
   rust_sp_secp256k1_v0_1_rfc6979_hmac_sha256 rng;
   unsigned int i;
   rust_sp_secp256k1_v0_1_scalar msg;
   unsigned char msgmod32[32];
   rust_sp_secp256k1_v0_1_scalar_set_b32(&msg, msg32, NULL);
   rust_sp_secp256k1_v0_1_scalar_get_b32(msgmod32, &msg);
   /* We feed a byte array to the PRNG as input, consisting of:
    * - the private key (32 bytes) and reduced message (32 bytes), see RFC 6979 3.2d.
    * - optionally 32 extra bytes of data, see RFC 6979 3.6 Additional Data.
    * - optionally 16 extra bytes with the algorithm name.
    * Because the arguments have distinct fixed lengths it is not possible for
    *  different argument mixtures to emulate each other and result in the same
    *  nonces.
    */
   buffer_append(keydata, &offset, key32, 32);
   buffer_append(keydata, &offset, msgmod32, 32);
   if (data != NULL) {
       buffer_append(keydata, &offset, data, 32);
   }
   if (algo16 != NULL) {
       buffer_append(keydata, &offset, algo16, 16);
   }
   rust_sp_secp256k1_v0_1_rfc6979_hmac_sha256_initialize(hash_ctx, &rng, keydata, offset);
   for (i = 0; ; i++) {
       rust_sp_secp256k1_v0_1_rfc6979_hmac_sha256_generate(hash_ctx, &rng, nonce32, 32);
       if (i == counter) break;
   }
   rust_sp_secp256k1_v0_1_rfc6979_hmac_sha256_finalize(&rng);

   rust_sp_secp256k1_v0_1_memclear_explicit(keydata, sizeof(keydata));
   rust_sp_secp256k1_v0_1_rfc6979_hmac_sha256_clear(&rng);
   return 1;
}

static int nonce_function_rfc6979(unsigned char *nonce32, const unsigned char *msg32, const unsigned char *key32, const unsigned char *algo16, void *data, unsigned int counter) {
    return nonce_function_rfc6979_impl(rust_sp_secp256k1_v0_1_get_hash_context(rust_sp_secp256k1_v0_1_context_static), nonce32, msg32, key32, algo16, data, counter);
}

const rust_sp_secp256k1_v0_1_nonce_function rust_sp_secp256k1_v0_1_nonce_function_rfc6979 = nonce_function_rfc6979;
const rust_sp_secp256k1_v0_1_nonce_function rust_sp_secp256k1_v0_1_nonce_function_default = nonce_function_rfc6979;

static int rust_sp_secp256k1_v0_1_ecdsa_sign_inner(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_scalar* r, rust_sp_secp256k1_v0_1_scalar* s, int* recid, const unsigned char *msg32, const unsigned char *seckey, rust_sp_secp256k1_v0_1_nonce_function noncefp, const void* noncedata) {
    rust_sp_secp256k1_v0_1_scalar sec, non, msg;
    int ret = 0;
    int is_sec_valid;
    unsigned char nonce32[32];
    unsigned int count = 0;
    /* Default initialization here is important so we won't pass uninit values to the cmov in the end */
    *r = rust_sp_secp256k1_v0_1_scalar_zero;
    *s = rust_sp_secp256k1_v0_1_scalar_zero;
    if (recid) {
        *recid = 0;
    }

    /* Fail if the secret key is invalid. */
    is_sec_valid = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sec, seckey);
    rust_sp_secp256k1_v0_1_scalar_cmov(&sec, &rust_sp_secp256k1_v0_1_scalar_one, !is_sec_valid);
    rust_sp_secp256k1_v0_1_scalar_set_b32(&msg, msg32, NULL);
    while (1) {
        int is_nonce_valid;

        if (noncefp == NULL || noncefp == rust_sp_secp256k1_v0_1_nonce_function_rfc6979) {
            /* Use ctx-aware function by default */
            ret = nonce_function_rfc6979_impl(rust_sp_secp256k1_v0_1_get_hash_context(ctx), nonce32, msg32, seckey, NULL, (void*)noncedata, count);
        } else {
            ret = !!noncefp(nonce32, msg32, seckey, NULL, (void*)noncedata, count);
        }

        if (!ret) {
            break;
        }
        is_nonce_valid = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&non, nonce32);
        /* The nonce is still secret here, but it being invalid is less likely than 1:2^255. */
        rust_sp_secp256k1_v0_1_declassify(ctx, &is_nonce_valid, sizeof(is_nonce_valid));
        if (is_nonce_valid) {
            ret = rust_sp_secp256k1_v0_1_ecdsa_sig_sign(&ctx->ecmult_gen_ctx, r, s, &sec, &msg, &non, recid);
            /* The final signature is no longer a secret, nor is the fact that we were successful or not. */
            rust_sp_secp256k1_v0_1_declassify(ctx, &ret, sizeof(ret));
            if (ret) {
                break;
            }
        }
        count++;
    }
    /* We don't want to declassify is_sec_valid and therefore the range of
     * seckey. As a result is_sec_valid is included in ret only after ret was
     * used as a branching variable. */
    ret &= is_sec_valid;
    rust_sp_secp256k1_v0_1_memclear_explicit(nonce32, sizeof(nonce32));
    rust_sp_secp256k1_v0_1_scalar_clear(&msg);
    rust_sp_secp256k1_v0_1_scalar_clear(&non);
    rust_sp_secp256k1_v0_1_scalar_clear(&sec);
    rust_sp_secp256k1_v0_1_scalar_cmov(r, &rust_sp_secp256k1_v0_1_scalar_zero, !ret);
    rust_sp_secp256k1_v0_1_scalar_cmov(s, &rust_sp_secp256k1_v0_1_scalar_zero, !ret);
    if (recid) {
        const int zero = 0;
        rust_sp_secp256k1_v0_1_int_cmov(recid, &zero, !ret);
    }
    return ret;
}

int rust_sp_secp256k1_v0_1_ecdsa_sign(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_ecdsa_signature *signature, const unsigned char *msghash32, const unsigned char *seckey, rust_sp_secp256k1_v0_1_nonce_function noncefp, const void* noncedata) {
    rust_sp_secp256k1_v0_1_scalar r, s;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash32 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = rust_sp_secp256k1_v0_1_ecdsa_sign_inner(ctx, &r, &s, NULL, msghash32, seckey, noncefp, noncedata);
    rust_sp_secp256k1_v0_1_ecdsa_signature_save(signature, &r, &s);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_seckey_verify(const rust_sp_secp256k1_v0_1_context* ctx, const unsigned char *seckey) {
    rust_sp_secp256k1_v0_1_scalar sec;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sec, seckey);
    rust_sp_secp256k1_v0_1_scalar_clear(&sec);
    return ret;
}

static int rust_sp_secp256k1_v0_1_ec_pubkey_create_helper(const rust_sp_secp256k1_v0_1_ecmult_gen_context *ecmult_gen_ctx, rust_sp_secp256k1_v0_1_scalar *seckey_scalar, rust_sp_secp256k1_v0_1_ge *p, const unsigned char *seckey) {
    int ret;

    ret = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(seckey_scalar, seckey);
    rust_sp_secp256k1_v0_1_scalar_cmov(seckey_scalar, &rust_sp_secp256k1_v0_1_scalar_one, !ret);

    rust_sp_secp256k1_v0_1_ecmult_gen_ge(ecmult_gen_ctx, p, seckey_scalar);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_create(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubkey, const unsigned char *seckey) {
    rust_sp_secp256k1_v0_1_ge p;
    rust_sp_secp256k1_v0_1_scalar seckey_scalar;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = rust_sp_secp256k1_v0_1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &p);
    rust_sp_secp256k1_v0_1_memczero(pubkey, sizeof(*pubkey), !ret);

    rust_sp_secp256k1_v0_1_scalar_clear(&seckey_scalar);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_seckey_negate(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *seckey) {
    rust_sp_secp256k1_v0_1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sec, seckey);
    rust_sp_secp256k1_v0_1_scalar_cmov(&sec, &rust_sp_secp256k1_v0_1_scalar_zero, !ret);
    rust_sp_secp256k1_v0_1_scalar_negate(&sec, &sec);
    rust_sp_secp256k1_v0_1_scalar_get_b32(seckey, &sec);

    rust_sp_secp256k1_v0_1_scalar_clear(&sec);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_negate(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubkey) {
    int ret = 0;
    rust_sp_secp256k1_v0_1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);

    ret = rust_sp_secp256k1_v0_1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        rust_sp_secp256k1_v0_1_ge_neg(&p, &p);
        rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &p);
    }
    return ret;
}


static int rust_sp_secp256k1_v0_1_ec_seckey_tweak_add_helper(rust_sp_secp256k1_v0_1_scalar *sec, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_scalar term;
    int overflow = 0;
    int ret = 0;

    rust_sp_secp256k1_v0_1_scalar_set_b32(&term, tweak32, &overflow);
    ret = (!overflow) & rust_sp_secp256k1_v0_1_eckey_privkey_tweak_add(sec, &term);
    rust_sp_secp256k1_v0_1_scalar_clear(&term);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_seckey_tweak_add(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *seckey, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak32 != NULL);

    ret = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sec, seckey);
    ret &= rust_sp_secp256k1_v0_1_ec_seckey_tweak_add_helper(&sec, tweak32);
    rust_sp_secp256k1_v0_1_scalar_cmov(&sec, &rust_sp_secp256k1_v0_1_scalar_zero, !ret);
    rust_sp_secp256k1_v0_1_scalar_get_b32(seckey, &sec);

    rust_sp_secp256k1_v0_1_scalar_clear(&sec);
    return ret;
}

static int rust_sp_secp256k1_v0_1_ec_pubkey_tweak_add_helper(rust_sp_secp256k1_v0_1_ge *p, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_scalar term;
    int overflow = 0;
    rust_sp_secp256k1_v0_1_scalar_set_b32(&term, tweak32, &overflow);
    return !overflow && rust_sp_secp256k1_v0_1_eckey_pubkey_tweak_add(p, &term);
}

int rust_sp_secp256k1_v0_1_ec_pubkey_tweak_add(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubkey, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_ge p;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak32 != NULL);

    ret = rust_sp_secp256k1_v0_1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    ret = ret && rust_sp_secp256k1_v0_1_ec_pubkey_tweak_add_helper(&p, tweak32);
    if (ret) {
        rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &p);
    }

    return ret;
}

int rust_sp_secp256k1_v0_1_ec_seckey_tweak_mul(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *seckey, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_scalar factor;
    rust_sp_secp256k1_v0_1_scalar sec;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak32 != NULL);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&factor, tweak32, &overflow);
    ret = rust_sp_secp256k1_v0_1_scalar_set_b32_seckey(&sec, seckey);
    ret &= (!overflow) & rust_sp_secp256k1_v0_1_eckey_privkey_tweak_mul(&sec, &factor);
    rust_sp_secp256k1_v0_1_scalar_cmov(&sec, &rust_sp_secp256k1_v0_1_scalar_zero, !ret);
    rust_sp_secp256k1_v0_1_scalar_get_b32(seckey, &sec);

    rust_sp_secp256k1_v0_1_scalar_clear(&sec);
    rust_sp_secp256k1_v0_1_scalar_clear(&factor);
    return ret;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_tweak_mul(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubkey, const unsigned char *tweak32) {
    rust_sp_secp256k1_v0_1_ge p;
    rust_sp_secp256k1_v0_1_scalar factor;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak32 != NULL);

    rust_sp_secp256k1_v0_1_scalar_set_b32(&factor, tweak32, &overflow);
    ret = !overflow && rust_sp_secp256k1_v0_1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        if (rust_sp_secp256k1_v0_1_eckey_pubkey_tweak_mul(&p, &factor)) {
            rust_sp_secp256k1_v0_1_pubkey_save(pubkey, &p);
        } else {
            ret = 0;
        }
    }

    return ret;
}

int rust_sp_secp256k1_v0_1_context_randomize(rust_sp_secp256k1_v0_1_context* ctx, const unsigned char *seed32) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rust_sp_secp256k1_v0_1_context_is_proper(ctx));

    if (rust_sp_secp256k1_v0_1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx)) {
        rust_sp_secp256k1_v0_1_ecmult_gen_blind(&ctx->ecmult_gen_ctx, rust_sp_secp256k1_v0_1_get_hash_context(ctx), seed32);
    }
    return 1;
}

int rust_sp_secp256k1_v0_1_ec_pubkey_combine(const rust_sp_secp256k1_v0_1_context* ctx, rust_sp_secp256k1_v0_1_pubkey *pubnonce, const rust_sp_secp256k1_v0_1_pubkey * const *pubnonces, size_t n) {
    size_t i;
    rust_sp_secp256k1_v0_1_gej Qj;
    rust_sp_secp256k1_v0_1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(n >= 1);
    ARG_CHECK(pubnonces != NULL);

    rust_sp_secp256k1_v0_1_gej_set_infinity(&Qj);

    for (i = 0; i < n; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
        rust_sp_secp256k1_v0_1_pubkey_load(ctx, &Q, pubnonces[i]);
        rust_sp_secp256k1_v0_1_gej_add_ge(&Qj, &Qj, &Q);
    }
    if (rust_sp_secp256k1_v0_1_gej_is_infinity(&Qj)) {
        return 0;
    }
    rust_sp_secp256k1_v0_1_ge_set_gej(&Q, &Qj);
    rust_sp_secp256k1_v0_1_pubkey_save(pubnonce, &Q);
    return 1;
}

int rust_sp_secp256k1_v0_1_tagged_sha256(const rust_sp_secp256k1_v0_1_context* ctx, unsigned char *hash32, const unsigned char *tag, size_t taglen, const unsigned char *msg, size_t msglen) {
    rust_sp_secp256k1_v0_1_sha256 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash32 != NULL);
    ARG_CHECK(tag != NULL);
    ARG_CHECK(msg != NULL);

    rust_sp_secp256k1_v0_1_sha256_initialize_tagged(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &sha, tag, taglen);
    rust_sp_secp256k1_v0_1_sha256_write(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &sha, msg, msglen);
    rust_sp_secp256k1_v0_1_sha256_finalize(rust_sp_secp256k1_v0_1_get_hash_context(ctx), &sha, hash32);
    rust_sp_secp256k1_v0_1_sha256_clear(&sha);
    return 1;
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/main_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/main_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
# include "modules/ellswift/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
# include "modules/silentpayments/main_impl.h"
#endif

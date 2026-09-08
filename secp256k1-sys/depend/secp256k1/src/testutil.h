/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_TESTUTIL_H
#define SECP256K1_TESTUTIL_H

#include "field.h"
#include "group.h"
#include "testrand.h"
#include "util.h"

/* Helper for when we need to check that the ctx-provided sha256 compression was called */
#define DEFINE_SHA256_TRANSFORM_PROBE(name)                                     \
    static int name##_called = 0;                                               \
    static void name(uint32_t *s, const unsigned char *msg, size_t rounds) {    \
        name##_called = 1;                                                      \
        rust_sp_secp256k1_v0_1_sha256_transform(s, msg, rounds);                             \
        s[0] ^= 0xdeadbeef; /* intentional perturbation for testing */          \
    }

/* group order of the secp256k1 curve in 32-byte big endian representation */
static const unsigned char rust_sp_secp256k1_v0_1_group_order_bytes[32] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41
};

static void testutil_random_fe(rust_sp_secp256k1_v0_1_fe *x) {
    unsigned char bin[32];
    do {
        testrand256(bin);
        if (rust_sp_secp256k1_v0_1_fe_set_b32_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero(rust_sp_secp256k1_v0_1_fe *nz) {
    do {
        testutil_random_fe(nz);
    } while (rust_sp_secp256k1_v0_1_fe_is_zero(nz));
}

static void testutil_random_fe_magnitude(rust_sp_secp256k1_v0_1_fe *fe, int m) {
    rust_sp_secp256k1_v0_1_fe zero;
    int n = testrand_int(m + 1);
    rust_sp_secp256k1_v0_1_fe_normalize(fe);
    if (n == 0) {
        return;
    }
    rust_sp_secp256k1_v0_1_fe_set_int(&zero, 0);
    rust_sp_secp256k1_v0_1_fe_negate(&zero, &zero, 0);
    rust_sp_secp256k1_v0_1_fe_mul_int_unchecked(&zero, n - 1);
    rust_sp_secp256k1_v0_1_fe_add(fe, &zero);
#ifdef VERIFY
    CHECK(fe->magnitude == n);
#endif
}

static void testutil_random_fe_test(rust_sp_secp256k1_v0_1_fe *x) {
    unsigned char bin[32];
    do {
        testrand256_test(bin);
        if (rust_sp_secp256k1_v0_1_fe_set_b32_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero_test(rust_sp_secp256k1_v0_1_fe *fe) {
    do {
        testutil_random_fe_test(fe);
    } while(rust_sp_secp256k1_v0_1_fe_is_zero(fe));
}

static void testutil_random_ge_x_magnitude(rust_sp_secp256k1_v0_1_ge *ge) {
    testutil_random_fe_magnitude(&ge->x, SECP256K1_GE_X_MAGNITUDE_MAX);
}

static void testutil_random_ge_y_magnitude(rust_sp_secp256k1_v0_1_ge *ge) {
    testutil_random_fe_magnitude(&ge->y, SECP256K1_GE_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_x_magnitude(rust_sp_secp256k1_v0_1_gej *gej) {
    testutil_random_fe_magnitude(&gej->x, SECP256K1_GEJ_X_MAGNITUDE_MAX);
}

static void testutil_random_gej_y_magnitude(rust_sp_secp256k1_v0_1_gej *gej) {
    testutil_random_fe_magnitude(&gej->y, SECP256K1_GEJ_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_z_magnitude(rust_sp_secp256k1_v0_1_gej *gej) {
    testutil_random_fe_magnitude(&gej->z, SECP256K1_GEJ_Z_MAGNITUDE_MAX);
}

static void testutil_random_ge_test(rust_sp_secp256k1_v0_1_ge *ge) {
    rust_sp_secp256k1_v0_1_fe fe;
    do {
        testutil_random_fe_test(&fe);
        if (rust_sp_secp256k1_v0_1_ge_set_xo_var(ge, &fe, testrand_bits(1))) {
            rust_sp_secp256k1_v0_1_fe_normalize(&ge->y);
            break;
        }
    } while(1);
}

static void testutil_random_ge_jacobian_test(rust_sp_secp256k1_v0_1_gej *gej, const rust_sp_secp256k1_v0_1_ge *ge) {
    rust_sp_secp256k1_v0_1_fe z;
    testutil_random_fe_non_zero_test(&z);
    rust_sp_secp256k1_v0_1_gej_set_ge(gej, ge);
    rust_sp_secp256k1_v0_1_gej_rescale(gej, &z);
}

static void testutil_random_gej_test(rust_sp_secp256k1_v0_1_gej *gej) {
    rust_sp_secp256k1_v0_1_ge ge;
    testutil_random_ge_test(&ge);
    testutil_random_ge_jacobian_test(gej, &ge);
}

static void testutil_random_pubkey_test(rust_sp_secp256k1_v0_1_pubkey *pk) {
    rust_sp_secp256k1_v0_1_ge ge;
    testutil_random_ge_test(&ge);
    rust_sp_secp256k1_v0_1_pubkey_save(pk, &ge);
}

static void testutil_random_scalar_order_test(rust_sp_secp256k1_v0_1_scalar *num) {
    do {
        unsigned char b32[32];
        int overflow = 0;
        testrand256_test(b32);
        rust_sp_secp256k1_v0_1_scalar_set_b32(num, b32, &overflow);
        if (overflow || rust_sp_secp256k1_v0_1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order(rust_sp_secp256k1_v0_1_scalar *num) {
    do {
        unsigned char b32[32];
        int overflow = 0;
        testrand256(b32);
        rust_sp_secp256k1_v0_1_scalar_set_b32(num, b32, &overflow);
        if (overflow || rust_sp_secp256k1_v0_1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order_b32(unsigned char *b32) {
    rust_sp_secp256k1_v0_1_scalar num;
    testutil_random_scalar_order(&num);
    rust_sp_secp256k1_v0_1_scalar_get_b32(b32, &num);
}

#endif /* SECP256K1_TESTUTIL_H */

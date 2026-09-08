/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H
#define SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H

#include "ecmult_compute_table.h"
#include "group_impl.h"
#include "field_impl.h"
#include "ecmult.h"
#include "util.h"

static void rust_sp_secp256k1_v0_1_ecmult_compute_table(rust_sp_secp256k1_v0_1_ge_storage* table, int window_g, const rust_sp_secp256k1_v0_1_gej* gen) {
    rust_sp_secp256k1_v0_1_gej gj;
    rust_sp_secp256k1_v0_1_ge ge, dgen;
    size_t j;

    gj = *gen;
    rust_sp_secp256k1_v0_1_ge_set_gej_var(&ge, &gj);
    rust_sp_secp256k1_v0_1_ge_to_storage(&table[0], &ge);

    rust_sp_secp256k1_v0_1_gej_double_var(&gj, gen, NULL);
    rust_sp_secp256k1_v0_1_ge_set_gej_var(&dgen, &gj);

    for (j = 1; j < ECMULT_TABLE_SIZE(window_g); ++j) {
        rust_sp_secp256k1_v0_1_gej_set_ge(&gj, &ge);
        rust_sp_secp256k1_v0_1_gej_add_ge_var(&gj, &gj, &dgen, NULL);
        rust_sp_secp256k1_v0_1_ge_set_gej_var(&ge, &gj);
        rust_sp_secp256k1_v0_1_ge_to_storage(&table[j], &ge);
    }
}

/* Like rust_sp_secp256k1_v0_1_ecmult_compute_table, but one for both gen and gen*2^128. */
static void rust_sp_secp256k1_v0_1_ecmult_compute_two_tables(rust_sp_secp256k1_v0_1_ge_storage* table, rust_sp_secp256k1_v0_1_ge_storage* table_128, int window_g, const rust_sp_secp256k1_v0_1_ge* gen) {
    rust_sp_secp256k1_v0_1_gej gj;
    int i;

    rust_sp_secp256k1_v0_1_gej_set_ge(&gj, gen);
    rust_sp_secp256k1_v0_1_ecmult_compute_table(table, window_g, &gj);
    for (i = 0; i < 128; ++i) {
        rust_sp_secp256k1_v0_1_gej_double_var(&gj, &gj, NULL);
    }
    rust_sp_secp256k1_v0_1_ecmult_compute_table(table_128, window_g, &gj);
}

#endif /* SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H */

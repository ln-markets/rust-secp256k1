/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECDSA_H
#define SECP256K1_ECDSA_H

#include <stddef.h>

#include "scalar.h"
#include "group.h"
#include "ecmult.h"

static int rust_sp_secp256k1_v0_1_ecdsa_sig_parse(rust_sp_secp256k1_v0_1_scalar *r, rust_sp_secp256k1_v0_1_scalar *s, const unsigned char *sig, size_t size);
static int rust_sp_secp256k1_v0_1_ecdsa_sig_serialize(unsigned char *sig, size_t *size, const rust_sp_secp256k1_v0_1_scalar *r, const rust_sp_secp256k1_v0_1_scalar *s);
static int rust_sp_secp256k1_v0_1_ecdsa_sig_verify(const rust_sp_secp256k1_v0_1_scalar* r, const rust_sp_secp256k1_v0_1_scalar* s, const rust_sp_secp256k1_v0_1_ge *pubkey, const rust_sp_secp256k1_v0_1_scalar *message);
static int rust_sp_secp256k1_v0_1_ecdsa_sig_sign(const rust_sp_secp256k1_v0_1_ecmult_gen_context *ctx, rust_sp_secp256k1_v0_1_scalar* r, rust_sp_secp256k1_v0_1_scalar* s, const rust_sp_secp256k1_v0_1_scalar *seckey, const rust_sp_secp256k1_v0_1_scalar *message, const rust_sp_secp256k1_v0_1_scalar *nonce, int *recid);

#endif /* SECP256K1_ECDSA_H */

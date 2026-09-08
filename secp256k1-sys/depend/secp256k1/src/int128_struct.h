#ifndef SECP256K1_INT128_STRUCT_H
#define SECP256K1_INT128_STRUCT_H

#include <stdint.h>
#include "util.h"

typedef struct {
  uint64_t lo;
  uint64_t hi;
} rust_sp_secp256k1_v0_1_uint128;

typedef rust_sp_secp256k1_v0_1_uint128 rust_sp_secp256k1_v0_1_int128;

#endif

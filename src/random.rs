// SPDX-License-Identifier: CC0-1.0

#![allow(dead_code)] // Introduced before the callers in the randomness API migration.

/// Obtains cryptographically secure randomness and mixes in CPU timing jitter where supported.
///
/// Used by random secret constructors. Returns the system RNG error on failure.
#[cfg(feature = "getrandom")]
pub(crate) fn strong_random32() -> Result<[u8; 32], getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(cpu_jitter(bytes, 32))
}

/// Obtains system randomness or zeroes, then mixes in CPU timing jitter where supported.
///
/// Used for auxiliary signing randomness and context randomization, never for secret generation.
///
/// With `std`, `getrandom` is enabled automatically. Outside Wasm and zkVM, CPU timing jitter
/// is always mixed in, requiring a working `std::time::Instant` implementation. Without `std`,
/// `getrandom` must be enabled explicitly.
///
/// The fallback has no cryptographic entropy guarantee and must not be the sole entropy source
/// for secret keys or nonces. On Wasm, zkVM, or without `std`, system RNG failure (or a disabled
/// `getrandom` feature) returns zeroes.
pub(crate) fn weak_random32() -> [u8; 32] {
    #[allow(unused_mut)] // Mutated when getrandom is enabled.
    let mut bytes = [0u8; 32];
    #[cfg(feature = "getrandom")]
    if getrandom::fill(&mut bytes).is_err() {
        bytes = [0u8; 32];
    }
    cpu_jitter(bytes, 1)
}

/// Mixes `iterations + 1` samples of CPU timing jitter into the input, or returns it unchanged on
/// unsupported targets.
///
/// The first sample is taken immediately after starting the clock and may contain little entropy.
/// One extra sample accounts for this initial measurement.
#[allow(unused_mut, unused_variables)] // Needed when CPU timing jitter is disabled.
fn cpu_jitter(mut bytes: [u8; 32], iterations: usize) -> [u8; 32] {
    // TODO: Support no_std jitter with a platform-specific or caller-provided timer.
    // Skip CPU timing jitter on Wasm and zkVM, where Instant::now() may panic.
    // Some *-unknown-uefi targets without usable clock support may also panic.
    #[cfg(all(feature = "std", not(any(target_family = "wasm", target_os = "zkvm"))))]
    {
        use std::time::Instant;

        use crate::ffi;

        // Adapt https://github.com/DavidVorick/userspace-rng/blob/main/src/lib.rs without RNG pools.
        const TAG: &[u8] = b"rust-secp256k1/weak_random32";
        let start = Instant::now();
        for _ in 0..=iterations {
            let elapsed = start.elapsed();
            for (byte, timing) in bytes.iter_mut().zip(elapsed.as_nanos().to_le_bytes()) {
                *byte ^= timing;
            }
            let mut mixed = [0u8; 32];
            // SAFETY: The static context supports hashing. Both buffers have the required sizes,
            // are valid for the call, and do not overlap.
            let ret = unsafe {
                ffi::secp256k1_tagged_sha256(
                    ffi::secp256k1_context_static,
                    mixed.as_mut_ptr(),
                    TAG.as_ptr(),
                    TAG.len(),
                    bytes.as_ptr(),
                    bytes.len(),
                )
            };
            debug_assert_eq!(ret, 1);
            bytes = mixed;
        }
    }
    bytes
}

#[cfg(all(test, feature = "std"))]
mod tests {
    #[test]
    fn weak_random32_varies() {
        let bytes = super::weak_random32();
        assert_ne!(bytes, [0u8; 32]);
        assert_ne!(bytes, super::weak_random32());
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn strong_random32_varies() {
        let bytes = super::strong_random32().unwrap();
        assert_ne!(bytes, [0u8; 32]);
        assert_ne!(bytes, super::strong_random32().unwrap());
    }
}

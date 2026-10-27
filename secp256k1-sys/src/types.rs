// SPDX-License-Identifier: CC0-1.0

#![allow(non_camel_case_types)]

// This is the same list that `core::ffi::c_int` uses. Once the MSRV passes
// 1.64, `c_int` and `c_uint` should become re-exports of `core::ffi`.
#[cfg(not(any(target_arch = "avr", target_arch = "msp430")))]
pub type c_int = i32;
#[cfg(any(target_arch = "avr", target_arch = "msp430"))]
pub type c_int = i16;

#[cfg(not(any(target_arch = "avr", target_arch = "msp430")))]
pub type c_uint = u32;
#[cfg(any(target_arch = "avr", target_arch = "msp430"))]
pub type c_uint = u16;

pub type c_uchar = u8;
pub type size_t = usize;

/// This might not match C's `c_char` exactly.
/// The way we use it makes it fine either way but this type shouldn't be used outside of the library.
pub type c_char = i8;

pub use core::ffi::c_void;
use core::mem::MaybeUninit;

/// A type that is as aligned as the biggest alignment for fundamental types in C
/// since C11 that means as aligned as `max_align_t` is.
/// the exact size/alignment is unspecified.
// 16 matches is as big as the biggest alignment in any arch that rust currently supports https://github.com/rust-lang/rust/blob/2c31b45ae878b821975c4ebd94cc1e49f6073fd0/library/std/src/sys_common/alloc.rs
#[repr(align(16))]
#[derive(Copy, Clone)]
#[allow(dead_code)] // We never access the inner data directly, only by way of a pointer.
pub struct AlignedType(MaybeUninit<[u8; 16]>);

impl AlignedType {
    pub fn zeroed() -> Self { AlignedType::ZERO }

    /// A static zeroed out AlignedType for use in static assignments of [AlignedType; _]
    pub const ZERO: AlignedType = AlignedType(MaybeUninit::new([0u8; 16]));

    /// An uninitialized AlignedType for use in assignments of [AlignedType; _] that do not need
    /// to be zeroed.
    pub const UNINIT: AlignedType = AlignedType(MaybeUninit::uninit());
}

impl Default for AlignedType {
    fn default() -> Self { AlignedType::ZERO }
}

#[cfg(all(feature = "alloc", not(rust_secp_no_symbol_renaming)))]
pub(crate) const ALIGN_TO: usize = core::mem::align_of::<AlignedType>();

#[cfg(test)]
mod tests {
    use std::alloc::{alloc, dealloc, Layout};
    use std::any::TypeId;
    use std::mem;
    use std::os::raw;

    use crate::{types, AlignedType};

    #[test]
    fn verify_types() {
        assert_eq!(TypeId::of::<types::c_int>(), TypeId::of::<raw::c_int>());
        assert_eq!(TypeId::of::<types::c_uchar>(), TypeId::of::<raw::c_uchar>());
        assert_eq!(TypeId::of::<types::c_uint>(), TypeId::of::<raw::c_uint>());

        // C's `char` can be signed or unsigned depending on platform. Thus, check
        // alignment and size, not exact type equality.
        assert_eq!(mem::size_of::<types::c_char>(), mem::size_of::<raw::c_char>());
        assert_eq!(mem::align_of::<types::c_char>(), mem::align_of::<raw::c_char>());
    }

    #[test]
    fn verify_alignment() {
        // `libc` does not define `max_align_t` for all targets we support, so
        // compare against the fundamental types that Rust knows about instead.
        let max_fundamental_align = [
            mem::align_of::<u64>(),
            mem::align_of::<u128>(),
            mem::align_of::<f64>(),
            mem::align_of::<usize>(),
            mem::align_of::<*const types::c_void>(),
        ]
        .iter()
        .max()
        .expect("array is not empty");

        assert!(mem::align_of::<AlignedType>() >= *max_fundamental_align);
    }

    #[test]
    fn aligned_type_from_uninit_memory() {
        // Safe code given a buffer, such as `Secp256k1::preallocated_new`, is free to read it.
        fn read_buffer(buf: &mut [AlignedType]) { buf[0] = buf[1]; }

        let layout = Layout::array::<AlignedType>(2).unwrap();
        unsafe {
            let ptr = alloc(layout);
            assert!(!ptr.is_null());
            let buf = core::slice::from_raw_parts_mut(ptr as *mut AlignedType, 2);
            read_buffer(buf);
            dealloc(ptr, layout);
        }
    }
}

#[doc(hidden)]
#[cfg(target_arch = "wasm32")]
pub fn sanity_checks_for_wasm() {
    use core::mem::{align_of, size_of};
    extern "C" {
        pub static WASM32_INT_SIZE: c_uchar;
        pub static WASM32_INT_ALIGN: c_uchar;

        pub static WASM32_UNSIGNED_INT_SIZE: c_uchar;
        pub static WASM32_UNSIGNED_INT_ALIGN: c_uchar;

        pub static WASM32_SIZE_T_SIZE: c_uchar;
        pub static WASM32_SIZE_T_ALIGN: c_uchar;

        pub static WASM32_UNSIGNED_CHAR_SIZE: c_uchar;
        pub static WASM32_UNSIGNED_CHAR_ALIGN: c_uchar;

        pub static WASM32_PTR_SIZE: c_uchar;
        pub static WASM32_PTR_ALIGN: c_uchar;
    }
    unsafe {
        assert_eq!(size_of::<c_int>(), WASM32_INT_SIZE as usize);
        assert_eq!(align_of::<c_int>(), WASM32_INT_ALIGN as usize);

        assert_eq!(size_of::<c_uint>(), WASM32_UNSIGNED_INT_SIZE as usize);
        assert_eq!(align_of::<c_uint>(), WASM32_UNSIGNED_INT_ALIGN as usize);

        assert_eq!(size_of::<size_t>(), WASM32_SIZE_T_SIZE as usize);
        assert_eq!(align_of::<size_t>(), WASM32_SIZE_T_ALIGN as usize);

        assert_eq!(size_of::<c_uchar>(), WASM32_UNSIGNED_CHAR_SIZE as usize);
        assert_eq!(align_of::<c_uchar>(), WASM32_UNSIGNED_CHAR_ALIGN as usize);

        assert_eq!(size_of::<*const ()>(), WASM32_PTR_SIZE as usize);
        assert_eq!(align_of::<*const ()>(), WASM32_PTR_ALIGN as usize);
    }
}

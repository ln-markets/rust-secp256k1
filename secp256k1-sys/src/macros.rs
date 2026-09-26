// SPDX-License-Identifier: CC0-1.0

/// Implement methods and traits for types that contain an inner array.
///
/// Also implements the fast unstable comparison functions by comparing the inner arrays directly.
/// For types that should compare only a subset of bytes (e.g. [`Keypair`]), pass a range as the
/// fourth argument.
///
/// [`Keypair`]: crate::Keypair
#[macro_export]
macro_rules! impl_array_newtype {
    ($thing:ident, $ty:ty, $len:expr) => {
        $crate::impl_array_newtype!($thing, $ty, $len, ..);
    };
    ($thing:ident, $ty:ty, $len:expr, $range:expr) => {
        impl $thing {
            /// Like `cmp::Ord` but faster and with no guarantees across library versions.
            ///
            /// The inner byte array of `Self` is passed across the FFI boundry, as such there are
            /// no guarantees on its layout and it is subject to change across library versions,
            /// even minor versions. For this reason comparison function implementations (e.g.
            /// `Ord`, `PartialEq`) take measures to ensure the data will remain constant (e.g., by
            /// serializing it to a guaranteed format). This means they may be slow, this function
            /// provides a faster comparison if you know that your types come from the same library
            /// version.
            pub fn cmp_fast_unstable(&self, other: &Self) -> core::cmp::Ordering {
                self[$range].cmp(&other[$range])
            }

            /// Like `cmp::Eq` but faster and with no guarantees across library versions.
            ///
            /// The inner byte array of `Self` is passed across the FFI boundry, as such there are
            /// no guarantees on its layout and it is subject to change across library versions,
            /// even minor versions. For this reason comparison function implementations (e.g.
            /// `Ord`, `PartialEq`) take measures to ensure the data will remain constant (e.g., by
            /// serializing it to a guaranteed format). This means they may be slow, this function
            /// provides a faster equality check if you know that your types come from the same
            /// library version.
            pub fn eq_fast_unstable(&self, other: &Self) -> bool { self[$range].eq(&other[$range]) }
        }

        impl AsRef<[$ty; $len]> for $thing {
            #[inline]
            /// Gets a reference to the underlying array
            fn as_ref(&self) -> &[$ty; $len] {
                let &$thing(ref dat) = self;
                dat
            }
        }

        impl<I> core::ops::Index<I> for $thing
        where
            [$ty]: core::ops::Index<I>,
        {
            type Output = <[$ty] as core::ops::Index<I>>::Output;

            #[inline]
            fn index(&self, index: I) -> &Self::Output { &self.0[index] }
        }

        impl $crate::CPtr for $thing {
            type Target = $ty;

            fn as_c_ptr(&self) -> *const Self::Target {
                let &$thing(ref dat) = self;
                if $len == 0 {
                    core::ptr::null()
                } else {
                    dat.as_ptr()
                }
            }

            fn as_mut_c_ptr(&mut self) -> *mut Self::Target {
                let &mut $thing(ref mut dat) = self;
                if $len == 0 {
                    core::ptr::null_mut()
                } else {
                    dat.as_mut_ptr()
                }
            }
        }
    };
}

#[macro_export]
macro_rules! impl_raw_debug {
    ($thing:ident) => {
        impl core::fmt::Debug for $thing {
            fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                for i in self[..].iter().cloned() {
                    write!(f, "{:02x}", i)?;
                }
                Ok(())
            }
        }
    };
}

/// Implements a hashed `Debug` for array newtypes which contain secret data.
#[macro_export]
macro_rules! impl_secret_debug {
    ($thing:ident) => {
        impl core::fmt::Debug for $thing {
            fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                struct Fingerprint([u8; 32]);

                impl core::fmt::Debug for Fingerprint {
                    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                        for byte in self.0.iter() {
                            write!(f, "{:02x}", byte)?;
                        }
                        Ok(())
                    }
                }

                const TAG: &[u8] = b"secp256k1-sys/secret-debug";
                let mut fingerprint = Fingerprint([0u8; 32]);
                // SAFETY: the output buffer is 32 bytes and the tag and message pointers are
                // valid for the lengths passed alongside them.
                let ret = unsafe {
                    $crate::secp256k1_tagged_sha256(
                        $crate::secp256k1_context_static,
                        fingerprint.0.as_mut_ptr(),
                        TAG.as_ptr(),
                        TAG.len(),
                        self.0.as_ptr(),
                        self.0.len(),
                    )
                };
                debug_assert_eq!(ret, 1);

                f.debug_tuple(stringify!($thing)).field(&fingerprint).finish()
            }
        }
    };
}

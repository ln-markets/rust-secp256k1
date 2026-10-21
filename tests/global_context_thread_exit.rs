// SPDX-License-Identifier: CC0-1.0

#![cfg(all(feature = "std", not(secp256k1_fuzz), target_os = "linux"))]

use std::panic::catch_unwind;
use std::sync::atomic::{AtomicBool, Ordering};

use secp256k1::{ecdsa, rerandomize_global_context, Message, PublicKey, SecretKey};

static SUCCEEDED: AtomicBool = AtomicBool::new(false);

struct SignOnDrop;

impl Drop for SignOnDrop {
    fn drop(&mut self) {
        let result = catch_unwind(|| {
            let secret = SecretKey::from_secret_bytes([1; 32]).unwrap();
            let message = Message::from_digest([2; 32]);
            let signature = ecdsa::sign(message, &secret);
            let public = PublicKey::from_secret_key(&secret);
            assert_eq!(ecdsa::verify(&signature, message, &public), Ok(()));
            rerandomize_global_context(&[3; 32]);
        });
        SUCCEEDED.store(result.is_ok(), Ordering::SeqCst);
    }
}

thread_local! {
    static SIGN_ON_DROP: SignOnDrop = const { SignOnDrop };
}

#[test]
fn global_context_usable_during_thread_local_destruction() {
    std::thread::spawn(|| {
        // Thread locals are destroyed in reverse order, so the global context is destroyed first.
        SIGN_ON_DROP.with(|_| {});
        rerandomize_global_context(&[0; 32]);
    })
    .join()
    .unwrap();

    assert!(SUCCEEDED.load(Ordering::SeqCst));
}

// SPDX-License-Identifier: CC0-1.0

//! # secp256k1 AVR test firmware
//!
//! AVR is an 8-bit Harvard-architecture target with no operating system, so the
//! normal test suite cannot run on it: `libtest` needs `std`, and so do several
//! of this crate's dev-dependencies. This firmware plays the role that
//! `no_std_test` plays for hosted targets. It exercises a handful of operations,
//! reports progress over the UART, and CI greps the emulator's serial output for
//! the success marker.
//!
//! Three AVR properties make this worth running, none of which any other target
//! in CI exercises:
//!
//!   * C's `int` is 16 bits, so `ffi::types::c_int` must narrow to match;
//!   * pointers are 16 bits;
//!   * there is no atomic compare-and-swap, so the global context always takes
//!     the stack-local fallback path in `context::spinlock`.
//!
//! It targets the ATmega2560 because the library does not come close to fitting
//! in the 32KB of flash on the more common ATmega328P.
//!
//! ## Why this file avoids `core::fmt`
//!
//! AVR is a Harvard architecture and `.rodata` has no flash addressing mode, so
//! avr-gcc copies read-only data into SRAM at startup. The ATmega2560 has only
//! 8KB of SRAM and the precomputed tables already claim most of it, which leaves
//! under 2KB of stack. `core::fmt` alone costs about 1.8KB of that, which is
//! enough to push signing past the limit, so output here is plain byte strings
//! and failures report a stage name rather than a formatted panic message.
//!
//! Run it locally with:
//!
//! ```text
//! cargo +nightly build --release
//! qemu-system-avr -machine mega2560 -display none -serial stdio \
//!     -bios target/avr-none/release/avr_test.elf
//! ```

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr;

use secp256k1::{ecdh, ecdsa, Message, PublicKey, SecretKey};

// USART0 on the ATmega2560, addressed in data space.
const UCSR0A: *mut u8 = 0xC0 as *mut u8;
const UCSR0B: *mut u8 = 0xC1 as *mut u8;
const UCSR0C: *mut u8 = 0xC2 as *mut u8;
const UBRR0L: *mut u8 = 0xC4 as *mut u8;
const UBRR0H: *mut u8 = 0xC5 as *mut u8;
const UDR0: *mut u8 = 0xC6 as *mut u8;

const UDRE0: u8 = 5; // "data register empty" in UCSR0A
const TXEN0: u8 = 3; // "transmitter enable" in UCSR0B

/// Configures USART0 for 9600 baud 8N1 at 16MHz.
fn uart_init() {
    // SAFETY: these are the MCU's memory-mapped USART0 registers, and this
    // firmware is the only thing running on the chip.
    unsafe {
        ptr::write_volatile(UBRR0H, 0);
        ptr::write_volatile(UBRR0L, 103);
        ptr::write_volatile(UCSR0C, 0x06); // 8 data bits, no parity, 1 stop bit
        ptr::write_volatile(UCSR0B, 1 << TXEN0);
    }
}

/// Writes a line to USART0, which the emulator surfaces as its serial port.
fn report(line: &[u8]) {
    // SAFETY: as above; we spin until the transmit buffer can accept each byte.
    unsafe {
        for byte in line.iter().chain(b"\n") {
            while ptr::read_volatile(UCSR0A) & (1 << UDRE0) == 0 {}
            ptr::write_volatile(UDR0, *byte);
        }
    }
}

/// Reports and halts if `cond` does not hold.
///
/// Used instead of `assert!` so that a failure prints a stage name we choose
/// rather than a formatted panic message.
fn check(cond: bool, what: &[u8]) {
    if !cond {
        report(b"FAILED:");
        report(what);
        halt();
    }
}

fn halt() -> ! { loop {} }

/// A fixed secret key. AVR has no entropy source and the `rand` feature needs
/// `std`, so the inputs here are hardcoded.
const SECRET: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

fn run() {
    let Ok(secret_key) = SecretKey::from_secret_bytes(SECRET) else {
        report(b"FAILED: secret key");
        halt();
    };
    let public_key = PublicKey::from_secret_key(&secret_key);
    let message = Message::from_digest([0xab; 32]);
    report(b"keys ok");

    // These free functions go through the global context, which on AVR always
    // falls back to a stack-local copy because the target has no atomic CAS.
    let sig = ecdsa::sign(message, &secret_key);
    check(ecdsa::verify(&sig, message, &public_key).is_ok(), b"ecdsa verify");
    report(b"ecdsa ok");

    let rec_sig = ecdsa::RecoverableSignature::sign_ecdsa_recoverable(message, &secret_key);
    check(ecdsa::verify(&rec_sig.to_standard(), message, &public_key).is_ok(), b"recoverable");
    // Recovery round trips through `c_int`, which is the type that has to narrow
    // to 16 bits on this target.
    check(rec_sig.recover_ecdsa(message).as_ref() == Ok(&public_key), b"recover");
    let (rec_id, data) = rec_sig.serialize_compact();
    check(
        ecdsa::RecoverableSignature::from_compact(&data, rec_id).as_ref() == Ok(&rec_sig),
        b"recid round trip",
    );
    report(b"recovery ok");

    let _ = ecdh::shared_secret_point(&public_key, &secret_key);
    report(b"ecdh ok");

    // Serialization round trips, which exercise the 16-bit `size_t` paths in the
    // C library.
    let serialized = public_key.serialize();
    check(
        PublicKey::from_byte_array_compressed(serialized).as_ref() == Ok(&public_key),
        b"pubkey round trip",
    );
    let der = sig.serialize_der();
    check(ecdsa::Signature::from_der(&der).as_ref() == Ok(&sig), b"der round trip");
    report(b"serialization ok");
}

#[no_mangle]
pub extern "C" fn main() -> ! {
    uart_init();
    report(b"secp256k1 avr test");

    run();

    // CI greps for this exact string, so it must be the last thing printed and
    // must only be reachable if every check above held.
    report(b"Verified Successfully!");

    halt()
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // Deliberately ignores `_info`: formatting the message would pull in
    // `core::fmt` and cost SRAM this firmware does not have.
    uart_init();
    report(b"PANICKED");
    halt()
}

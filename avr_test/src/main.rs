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
//! ## What does not fit
//!
//! AVR is a Harvard architecture and `.rodata` has no flash addressing mode, so
//! avr-gcc copies read-only data into SRAM at startup. The ATmega2560 has only
//! 8KB of SRAM and the precomputed tables and other constants already claim
//! 4.5KB of it, which leaves about 3.5KB of stack. Key generation and signing fit,
//! but ECDSA verification, public key recovery and ECDH each need over 4KB, so
//! they cannot run at all. Instead of verifying what it signs, the firmware checks
//! its outputs against known answers computed on an x86_64 host.
//!
//! For the same reason, this file avoids `core::fmt` and reports failures as
//! a stage name rather than a formatted panic message. It also measures how
//! much stack was left unused, since an overflow would silently overwrite the
//! tables rather than fault.
//!
//! ## Running it
//!
//! QEMU cannot run this firmware: its AVR `ELPM` instruction ignores `RAMPZ`.
//! Use simavr instead, which exits once the firmware halts:
//!
//! ```text
//! cargo +nightly build --release
//! simavr -m atmega2560 -f 16000000 target/avr-none/release/avr_test.elf
//! ```

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

use core::arch::asm;
use core::panic::PanicInfo;
use core::ptr::{self, addr_of, addr_of_mut};

use secp256k1::{ecdsa, Message, PublicKey, SecretKey};

// USART0 on the ATmega2560, addressed in data space.
const UCSR0A: *mut u8 = 0xC0 as *mut u8;
const UCSR0B: *mut u8 = 0xC1 as *mut u8;
const UCSR0C: *mut u8 = 0xC2 as *mut u8;
const UBRR0L: *mut u8 = 0xC4 as *mut u8;
const UBRR0H: *mut u8 = 0xC5 as *mut u8;
const UDR0: *mut u8 = 0xC6 as *mut u8;

const UDRE0: u8 = 5; // "data register empty" in UCSR0A
const TXC0: u8 = 6; // "transmit complete" in UCSR0A
const TXEN0: u8 = 3; // "transmitter enable" in UCSR0B

// The stack pointer and sleep mode control registers, addressed in data space.
const SPL: *const u8 = 0x5D as *const u8;
const SPH: *const u8 = 0x5E as *const u8;
const SMCR: *mut u8 = 0x53 as *mut u8;

extern "C" {
    /// The end of `.data` and `.bss`, from avr-libc's linker script. The stack
    /// grows down towards it.
    static mut __heap_start: u8;
}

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

/// Writes bytes to USART0, which the emulator surfaces as its serial port.
fn write(bytes: &[u8]) {
    // SAFETY: as above; we spin until the transmit buffer can accept each byte.
    unsafe {
        for byte in bytes {
            while ptr::read_volatile(UCSR0A) & (1 << UDRE0) == 0 {}
            // Clear "transmit complete" so that `halt` can wait for this byte.
            ptr::write_volatile(UCSR0A, 1 << TXC0);
            ptr::write_volatile(UDR0, *byte);
        }
    }
}

/// Writes a line to USART0.
fn report(line: &[u8]) {
    write(line);
    write(b"\n");
}

/// Writes `n` to USART0 in decimal.
fn write_decimal(mut n: u16) {
    let mut digits = [0u8; 5];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    write(&digits[start..]);
}

/// Reports and halts if `cond` does not hold.
///
/// Used instead of `assert!` so that a failure prints a stage name we choose
/// rather than a formatted panic message.
fn check(cond: bool, what: &[u8]) {
    if !cond {
        fail(what);
    }
}

fn fail(what: &[u8]) -> ! {
    report(b"FAILED:");
    report(what);
    halt()
}

/// Waits for the UART to finish sending, then stops the CPU.
///
/// Sleeping with interrupts disabled never wakes, and simavr treats it as the
/// program exiting.
fn halt() -> ! {
    // SAFETY: memory-mapped registers as above, and `cli; sleep` touches only
    // the interrupt flag.
    unsafe {
        while ptr::read_volatile(UCSR0A) & (1 << TXC0) == 0 {}
        ptr::write_volatile(SMCR, (0b010 << 1) | 1); // power-down mode, sleep enabled
        loop {
            asm!("cli", "sleep");
        }
    }
}

/// Marks unused stack so that [`stack_headroom`] can tell how deep it got.
const STACK_PAINT: u8 = 0xa5;

/// Fills the memory between the end of static data and the stack pointer with
/// [`STACK_PAINT`].
fn paint_stack() {
    // SAFETY: nothing is allocated between `__heap_start` and the stack, and we
    // stop short of the stack pointer to leave room for this function's frame.
    unsafe {
        let sp = (ptr::read_volatile(SPH) as usize) << 8 | ptr::read_volatile(SPL) as usize;
        let mut p = addr_of_mut!(__heap_start);
        while (p as usize) < sp - 32 {
            ptr::write_volatile(p, STACK_PAINT);
            p = p.add(1);
        }
    }
}

/// Returns how many bytes above the end of static data the stack never reached.
fn stack_headroom() -> u16 {
    // SAFETY: as for `paint_stack`; this only reads the same memory back.
    unsafe {
        let mut p = addr_of!(__heap_start);
        let mut n = 0;
        while ptr::read_volatile(p) == STACK_PAINT {
            n += 1;
            p = p.add(1);
        }
        n
    }
}

/// A fixed secret key. AVR has no entropy source and the `rand` feature needs
/// `std`, so the inputs here are hardcoded.
const SECRET: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

/// The compressed public key for [`SECRET`], computed on x86_64.
const PUBLIC_KEY: [u8; 33] = [
    0x03, 0x46, 0x46, 0xae, 0x50, 0x47, 0x31, 0x6b, 0x42, 0x30, 0xd0, 0x08, 0x6c, 0x8a, 0xce, 0xc6,
    0x87, 0xf0, 0x0b, 0x1c, 0xd9, 0xd1, 0xdc, 0x63, 0x4f, 0x6c, 0xb3, 0x58, 0xac, 0x0a, 0x9a, 0x8f,
    0xff,
];

/// The compact ECDSA signature of `[0xab; 32]` by [`SECRET`], computed on
/// x86_64. Signing is deterministic (RFC 6979), so the AVR must produce exactly
/// these bytes.
const SIGNATURE: [u8; 64] = [
    0xbe, 0x38, 0x5b, 0x64, 0x0c, 0x9c, 0x28, 0xba, 0x44, 0x27, 0xf8, 0xd1, 0xc6, 0xb2, 0xb0, 0x64,
    0x74, 0x45, 0x97, 0x53, 0x45, 0x68, 0xfd, 0x4e, 0x40, 0xa7, 0x39, 0x19, 0xbc, 0x10, 0x23, 0x6e,
    0x62, 0x1b, 0x86, 0x8e, 0x7f, 0x8e, 0x9c, 0xf3, 0xe0, 0xf6, 0xa7, 0x0c, 0x26, 0x17, 0x65, 0x54,
    0x63, 0x61, 0x52, 0xcd, 0x7c, 0x12, 0x7e, 0xbe, 0x35, 0x45, 0xa8, 0x73, 0x79, 0x05, 0xea, 0x8b,
];

fn run() {
    // These free functions go through the global context, which on AVR always
    // falls back to a stack-local copy because the target has no atomic CAS.
    let Ok(secret_key) = SecretKey::from_secret_bytes(SECRET) else { fail(b"secret key") };
    let public_key = PublicKey::from_secret_key(&secret_key);
    check(public_key.serialize() == PUBLIC_KEY, b"public key");
    // Parsing a compressed key takes a field square root.
    check(
        PublicKey::from_byte_array_compressed(PUBLIC_KEY).as_ref() == Ok(&public_key),
        b"pubkey round trip",
    );
    report(b"keys ok");

    let message = Message::from_digest([0xab; 32]);
    let sig = ecdsa::sign_deterministic(message, &secret_key);
    check(sig.serialize_compact() == SIGNATURE, b"ecdsa sign");
    // Serialization round trips exercise the 16-bit `size_t` paths in the C
    // library.
    let der = sig.serialize_der();
    check(ecdsa::Signature::from_der(&der).as_ref() == Ok(&sig), b"der round trip");
    report(b"ecdsa ok");

    let rec_sig = ecdsa::RecoverableSignature::sign_deterministic(message, &secret_key);
    check(rec_sig.to_standard() == sig, b"recoverable sign");
    // The recovery ID round trips through `c_int`, which is the type that has to
    // narrow to 16 bits on this target.
    let (rec_id, data) = rec_sig.serialize_compact();
    check(rec_id == ecdsa::RecoveryId::Zero && data == SIGNATURE, b"recoverable compact");
    check(
        ecdsa::RecoverableSignature::from_compact(data, rec_id).as_ref() == Ok(&rec_sig),
        b"recid round trip",
    );
    report(b"recovery ok");
}

#[no_mangle]
pub extern "C" fn main() -> ! {
    paint_stack();
    uart_init();
    report(b"secp256k1 avr test");

    run();

    let headroom = stack_headroom();
    write(b"stack headroom: ");
    write_decimal(headroom);
    report(b" bytes");
    check(headroom > 0, b"stack overflow");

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

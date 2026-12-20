//! 100% From-Scratch, Zero-Dependency, `#![no_std]` Post-Quantum Cryptography Core
//!
//! Compiles to a hermetic freestanding `.wasm` (0 host imports) and native library.
//! Build with `--no-default-features` to consume the pure safe Rust API with zero FFI code.

#![cfg_attr(all(not(test), not(kani)), no_std)]

pub mod aes_gcm;
pub mod ct;
pub mod envelope;
pub mod frodokem1344;
pub mod hqc256;
pub mod hybrid_sig;
pub mod keccak;
pub mod mldsa87;
pub mod mlkem1024;
pub mod rigidity;
pub mod secret;
pub mod simd;
pub mod slhdsa256s;
pub mod x25519;

#[cfg(all(not(test), not(kani), target_arch = "wasm32"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(all(not(test), not(kani), not(target_arch = "wasm32")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// Hardened C-ABI / Freestanding WASM Boundary (feature = "ffi")
// ---------------------------------------------------------------------------


#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(feature = "ffi")]
pub use ffi::*;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod redteam_pocs;

#[cfg(kani)]
mod kani_proofs;

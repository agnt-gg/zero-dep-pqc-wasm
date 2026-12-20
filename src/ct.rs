//! Constant-time primitives and volatile memory zeroization.
//! Zero branches on secret data; zero lookup tables; inline-assembly optimization
//! barriers on native x86_64/aarch64 targets and `black_box` on freestanding wasm32;
//! volatile write fences prevent LLVM dead-store elimination.

#[cfg(not(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64"))))]
use core::hint::black_box;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

#[cfg(feature = "ctgrind")]
extern "C" {
    /// Supplied by the taint-tracking harness; marks `len` bytes at `ptr` as public.
    fn pqc_ctgrind_declassify(ptr: *mut u8, len: usize);
}

/// Marks an accept/reject verdict as public and returns it unchanged.
///
/// Compiles to nothing in normal builds. With `--features ctgrind` it calls the harness hook so
/// that a taint tracker permits control flow to depend on this one value. Each call site is a
/// deliberate release of a single verdict that the caller's return code reveals anyway.
#[inline(always)]
pub fn declassify_u8(v: u8) -> u8 {
    #[cfg(feature = "ctgrind")]
    {
        let mut x = v;
        unsafe { pqc_ctgrind_declassify(&mut x as *mut u8, 1) };
        x
    }
    #[cfg(not(feature = "ctgrind"))]
    {
        v
    }
}

/// Compiler optimization barrier for a `u8` mask/value.
#[inline(always)]
pub fn ct_barrier_u8(x: u8) -> u8 {
    #[cfg(all(not(miri), not(kani), target_arch = "x86_64"))]
    unsafe {
        let mut v = x;
        core::arch::asm!("/* {0} */", inout(reg_byte) v, options(pure, nomem, preserves_flags, nostack));
        v
    }
    #[cfg(all(not(miri), not(kani), target_arch = "aarch64"))]
    unsafe {
        let mut w = x as u32;
        core::arch::asm!("/* {0:w} */", inout(reg) w, options(pure, nomem, preserves_flags, nostack));
        w as u8
    }
    #[cfg(not(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        black_box(x)
    }
}

/// Compiler optimization barrier for a `u16` mask/value.
#[inline(always)]
pub fn ct_barrier_u16(x: u16) -> u16 {
    #[cfg(all(not(miri), not(kani), target_arch = "x86_64"))]
    unsafe {
        let mut v = x;
        core::arch::asm!("/* {0:x} */", inout(reg) v, options(pure, nomem, preserves_flags, nostack));
        v
    }
    #[cfg(all(not(miri), not(kani), target_arch = "aarch64"))]
    unsafe {
        let mut w = x as u32;
        core::arch::asm!("/* {0:w} */", inout(reg) w, options(pure, nomem, preserves_flags, nostack));
        w as u16
    }
    #[cfg(not(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        black_box(x)
    }
}

/// Compiler optimization barrier for a `u32` mask/value.
#[inline(always)]
pub fn ct_barrier_u32(x: u32) -> u32 {
    #[cfg(all(not(miri), not(kani), target_arch = "x86_64"))]
    unsafe {
        let mut v = x;
        core::arch::asm!("/* {0:e} */", inout(reg) v, options(pure, nomem, preserves_flags, nostack));
        v
    }
    #[cfg(all(not(miri), not(kani), target_arch = "aarch64"))]
    unsafe {
        let mut v = x;
        core::arch::asm!("/* {0:w} */", inout(reg) v, options(pure, nomem, preserves_flags, nostack));
        v
    }
    #[cfg(not(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        black_box(x)
    }
}

/// Compiler optimization barrier for a `u64` mask/value.
#[inline(always)]
pub fn ct_barrier_u64(x: u64) -> u64 {
    #[cfg(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe {
        let mut v = x;
        core::arch::asm!("/* {0} */", inout(reg) v, options(pure, nomem, preserves_flags, nostack));
        v
    }
    #[cfg(not(all(not(miri), not(kani), any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        black_box(x)
    }
}

/// Panic-formatter-free byte copy (avoids pulling `core::fmt` + integer division
/// into freestanding WASM via `slice::copy_from_slice`'s formatted panic string).
#[inline(always)]
pub fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = if dst.len() < src.len() { dst.len() } else { src.len() };
    let mut i = 0;
    while i < n {
        dst[i] = src[i];
        i += 1;
    }
}

/// Volatile-zeroize a byte slice so LLVM cannot elide the wipe.
#[inline(never)]
pub fn ct_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, mutable reference inside `buf`.
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
pub fn ct_zeroize_u16(buf: &mut [u16]) {
    for x in buf.iter_mut() {
        unsafe { write_volatile(x as *mut u16, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
pub fn ct_zeroize_i16(buf: &mut [i16]) {
    for x in buf.iter_mut() {
        unsafe { write_volatile(x as *mut i16, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
pub fn ct_zeroize_i32(buf: &mut [i32]) {
    for x in buf.iter_mut() {
        unsafe { write_volatile(x as *mut i32, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
pub fn ct_zeroize_u32(buf: &mut [u32]) {
    for x in buf.iter_mut() {
        unsafe { write_volatile(x as *mut u32, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
pub fn ct_zeroize_u64(buf: &mut [u64]) {
    for x in buf.iter_mut() {
        unsafe { write_volatile(x as *mut u64, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Scrubs up to 4 KB of dead caller stack frames where LLVM may have spilled secret
/// registers during preceding cryptographic operations. Marked `#[inline(never)]` so
/// its frame overlays the recently vacated stack region.
#[inline(never)]
pub fn ct_stack_burn() {
    let mut scratch = [0u64; 512];
    ct_zeroize_u64(&mut scratch);
}

/// Constant-time equality over equal-length byte slices.
/// Returns 1 if equal, 0 otherwise.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u32 = 0;
    let mut i = 0;
    while i < a.len() {
        diff |= (a[i] ^ b[i]) as u32;
        i += 1;
    }
    let diff = ct_barrier_u32(diff);
    let nz = (diff | diff.wrapping_neg()) >> 31;
    (nz ^ 1) as u8
}

/// Constant-time byte slice selection: if cond == 1 choose `a`, if cond == 0 choose `b`.
#[inline(never)]
pub fn ct_select_bytes(cond: u8, a: &[u8], b: &[u8], out: &mut [u8]) {
    debug_assert_eq!(a.len(), b.len());
    debug_assert_eq!(a.len(), out.len());
    let mask = ct_barrier_u8(cond.wrapping_neg());
    let inv = !mask;
    let mut i = 0;
    while i < out.len() {
        out[i] = (a[i] & mask) | (b[i] & inv);
        i += 1;
    }
}

/// Constant-time conditional swap of two u64 values when swap == 1.
#[inline(always)]
pub fn ct_cswap_u64(swap: u64, a: &mut u64, b: &mut u64) {
    let mask = ct_barrier_u64(swap.wrapping_neg());
    let x = (*a ^ *b) & mask;
    *a ^= x;
    *b ^= x;
}

/// Constant-time non-zero check for u32: returns 1 if x != 0, else 0.
#[inline(always)]
pub fn ct_nz_u32(x: u32) -> u32 {
    let x = ct_barrier_u32(x);
    let nx = ct_barrier_u32(x.wrapping_neg());
    ct_barrier_u32((x | nx) >> 31)
}

/// Constant-time equality for u32: returns 1 if a == b, else 0.
#[inline(always)]
pub fn ct_eq_u32(a: u32, b: u32) -> u32 {
    ct_barrier_u32(ct_nz_u32(a ^ b) ^ 1)
}

/// Constant-time unsigned less-than: returns 1 if a < b, else 0.
/// Standard Hacker's Delight formula: (a < b) iff MSB((~a & b) | ((~a | b) & (a - b))) == 1.
#[inline(always)]
pub fn ct_ult_u32(a: u32, b: u32) -> u32 {
    let a = ct_barrier_u32(a);
    let b = ct_barrier_u32(b);
    let d = ct_barrier_u32(a.wrapping_sub(b));
    ct_barrier_u32((((!a) & b) | (((!a) | b) & d)) >> 31)
}

/// Constant-time absolute value for i32, returning u32 with zero branches.
#[inline(always)]
pub fn ct_abs_i32(x: i32) -> u32 {
    let x = ct_barrier_u32(x as u32) as i32;
    let m = ct_barrier_u32((x >> 31) as u32) as i32;
    (x ^ m).wrapping_sub(m) as u32
}

/// Constant-time select u32: cond in {0, 1}; returns a if cond == 1 else b.
#[inline(always)]
pub fn ct_select_u32(cond: u32, a: u32, b: u32) -> u32 {
    let mask = ct_barrier_u32(cond.wrapping_neg());
    (a & mask) | (b & !mask)
}

/// Constant-time select i32: cond in {0, 1}; returns a if cond == 1 else b.
#[inline(always)]
pub fn ct_select_i32(cond: u32, a: i32, b: i32) -> i32 {
    let mask = ct_barrier_u32(cond.wrapping_neg()) as i32;
    (a & mask) | (b & !mask)
}

//! 100% From-Scratch, Zero-Dependency, `#![no_std]` Post-Quantum Cryptography Core
//!
//! Compiles to a hermetic freestanding `.wasm` (0 host imports) and native library.
//! Build with `--no-default-features` to consume the pure safe Rust API with zero FFI code.

#![cfg_attr(all(not(test), not(kani)), no_std)]

pub mod aes_gcm;
pub mod ct;
pub mod envelope;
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
pub mod ffi {
    use super::*;
    use core::ptr::NonNull;

    /// Error code returned when any FFI pointer is null, overflows, exceeds WASM arena
    /// bounds, or aliases an output buffer.
    pub const ERR_INVALID_PTR: i32 = -100;
    pub const ERR_INVALID_SLOT: i32 = -101;

    // Static Linear-Memory Arena (Zero Heap Allocator in WASM)
    pub const ARENA_SIZE: usize = 256 * 1024;
    static mut IO_ARENA: [u8; ARENA_SIZE] = [0u8; ARENA_SIZE];

    /// Validate that `[ptr, ptr + len)` does not overflow, is non-null when `len > 0`,
    /// and (on `wasm32`) lies strictly inside `IO_ARENA`.
    #[inline]
    pub fn check_range(ptr: *const u8, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        if ptr.is_null() {
            return false;
        }
        let start = ptr as usize;
        let end = match start.checked_add(len) {
            Some(e) => e,
            None => return false,
        };
        if len > isize::MAX as usize {
            return false;
        }
        #[cfg(target_arch = "wasm32")]
        {
            let base = core::ptr::addr_of!(IO_ARENA) as usize;
            let limit = base + ARENA_SIZE;
            if start < base || end > limit {
                return false;
            }
        }
        let _ = end;
        true
    }

    /// Return `true` iff two non-empty byte ranges overlap in memory.
    #[inline]
    pub fn ranges_overlap(a_ptr: *const u8, a_len: usize, b_ptr: *const u8, b_len: usize) -> bool {
        if a_len == 0 || b_len == 0 {
            return false;
        }
        let a0 = a_ptr as usize;
        let b0 = b_ptr as usize;
        let a1 = match a0.checked_add(a_len) {
            Some(v) => v,
            None => return true,
        };
        let b1 = match b0.checked_add(b_len) {
            Some(v) => v,
            None => return true,
        };
        a0 < b1 && b0 < a1
    }

    /// Check that an output range `(out_ptr, out_len)` does not overlap any range in `others`.
    #[inline]
    pub fn out_disjoint(out_ptr: *mut u8, out_len: usize, others: &[(*const u8, usize)]) -> bool {
        let mut i = 0;
        while i < others.len() {
            if ranges_overlap(out_ptr as *const u8, out_len, others[i].0, others[i].1) {
                return false;
            }
            i += 1;
        }
        true
    }

    #[inline]
    unsafe fn as_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
        if !check_range(ptr, len) {
            return None;
        }
        if len == 0 {
            Some(core::slice::from_raw_parts(NonNull::<u8>::dangling().as_ptr(), 0))
        } else {
            Some(core::slice::from_raw_parts(ptr, len))
        }
    }

    #[inline]
    unsafe fn as_slice_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
        if !check_range(ptr as *const u8, len) {
            return None;
        }
        if len == 0 {
            Some(core::slice::from_raw_parts_mut(NonNull::<u8>::dangling().as_ptr(), 0))
        } else {
            Some(core::slice::from_raw_parts_mut(ptr, len))
        }
    }

    #[inline]
    unsafe fn as_array<'a, const N: usize>(ptr: *const u8) -> Option<&'a [u8; N]> {
        if !check_range(ptr, N) {
            return None;
        }
        Some(&*(ptr as *const [u8; N]))
    }

    #[inline]
    unsafe fn as_array_mut<'a, const N: usize>(ptr: *mut u8) -> Option<&'a mut [u8; N]> {
        if !check_range(ptr as *const u8, N) {
            return None;
        }
        Some(&mut *(ptr as *mut [u8; N]))
    }

    // -----------------------------------------------------------------------
    // Arena & Parameter Rigidity Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_arena_ptr() -> *mut u8 {
        core::ptr::addr_of_mut!(IO_ARENA) as *mut u8
    }

    #[no_mangle]
    pub extern "C" fn wasm_arena_size() -> usize {
        ARENA_SIZE
    }

    #[no_mangle]
    pub extern "C" fn wasm_wipe_arena() {
        unsafe {
            let ptr = core::ptr::addr_of_mut!(IO_ARENA) as *mut u8;
            let slice = core::slice::from_raw_parts_mut(ptr, ARENA_SIZE);
            ct::ct_zeroize(slice);
        }
    }

    #[no_mangle]
    pub extern "C" fn wasm_verify_parameter_rigidity() -> u32 {
        rigidity::verify_parameter_rigidity()
    }

    // -----------------------------------------------------------------------
    // FIPS 202 / SP 800-185 Hash, XOF & KMAC Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_sha3_256(in_ptr: *const u8, in_len: usize, out_ptr: *mut u8) -> i32 {
        if !out_disjoint(out_ptr, 32, &[(in_ptr, in_len)]) {
            return ERR_INVALID_PTR;
        }
        let (input, out) = unsafe {
            match (as_slice(in_ptr, in_len), as_slice_mut(out_ptr, 32)) {
                (Some(i), Some(o)) => (i, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        let digest = keccak::sha3_256(input);
        ct::copy_bytes(out, &digest);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_sha3_512(in_ptr: *const u8, in_len: usize, out_ptr: *mut u8) -> i32 {
        if !out_disjoint(out_ptr, 64, &[(in_ptr, in_len)]) {
            return ERR_INVALID_PTR;
        }
        let (input, out) = unsafe {
            match (as_slice(in_ptr, in_len), as_slice_mut(out_ptr, 64)) {
                (Some(i), Some(o)) => (i, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        let digest = keccak::sha3_512(input);
        ct::copy_bytes(out, &digest);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_shake128(
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_len, &[(in_ptr, in_len)]) {
            return ERR_INVALID_PTR;
        }
        let (input, out) = unsafe {
            match (as_slice(in_ptr, in_len), as_slice_mut(out_ptr, out_len)) {
                (Some(i), Some(o)) => (i, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        keccak::shake128(input, out);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_shake256(
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_len, &[(in_ptr, in_len)]) {
            return ERR_INVALID_PTR;
        }
        let (input, out) = unsafe {
            match (as_slice(in_ptr, in_len), as_slice_mut(out_ptr, out_len)) {
                (Some(i), Some(o)) => (i, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        keccak::shake256(input, out);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_kmac256(
        key_ptr: *const u8,
        key_len: usize,
        data_ptr: *const u8,
        data_len: usize,
        cust_ptr: *const u8,
        cust_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_len, &[(key_ptr, key_len), (data_ptr, data_len), (cust_ptr, cust_len)]) {
            return ERR_INVALID_PTR;
        }
        let (key, data, cust, out) = unsafe {
            match (
                as_slice(key_ptr, key_len),
                as_slice(data_ptr, data_len),
                as_slice(cust_ptr, cust_len),
                as_slice_mut(out_ptr, out_len),
            ) {
                (Some(k), Some(d), Some(c), Some(o)) => (k, d, c, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        keccak::kmac256(key, data, cust, out);
        0
    }

    // -----------------------------------------------------------------------
    // Bitsliced AES-256-GCM Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_aes256_gcm_encrypt(
        key_ptr: *const u8,
        iv_ptr: *const u8,
        aad_ptr: *const u8,
        aad_len: usize,
        pt_ptr: *const u8,
        pt_len: usize,
        ct_ptr: *mut u8,
        tag_ptr: *mut u8,
    ) -> i32 {
        let ins = [(key_ptr, 32), (iv_ptr, 12), (aad_ptr, aad_len), (pt_ptr, pt_len)];
        if !out_disjoint(ct_ptr, pt_len, &ins)
            || !out_disjoint(tag_ptr, 16, &ins)
            || ranges_overlap(ct_ptr as *const u8, pt_len, tag_ptr as *const u8, 16)
        {
            return ERR_INVALID_PTR;
        }
        let (key, iv, aad, pt, ct, tag) = unsafe {
            match (
                as_array::<32>(key_ptr),
                as_array::<12>(iv_ptr),
                as_slice(aad_ptr, aad_len),
                as_slice(pt_ptr, pt_len),
                as_slice_mut(ct_ptr, pt_len),
                as_array_mut::<16>(tag_ptr),
            ) {
                (Some(k), Some(v), Some(a), Some(p), Some(c), Some(t)) => (k, v, a, p, c, t),
                _ => return ERR_INVALID_PTR,
            }
        };
        if aes_gcm::aes256_gcm_encrypt(key, iv, aad, pt, ct, tag) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_aes256_gcm_decrypt(
        key_ptr: *const u8,
        iv_ptr: *const u8,
        aad_ptr: *const u8,
        aad_len: usize,
        ct_ptr: *const u8,
        ct_len: usize,
        tag_ptr: *const u8,
        pt_ptr: *mut u8,
    ) -> i32 {
        let ins = [(key_ptr, 32), (iv_ptr, 12), (aad_ptr, aad_len), (ct_ptr, ct_len), (tag_ptr, 16)];
        if !out_disjoint(pt_ptr, ct_len, &ins) {
            return ERR_INVALID_PTR;
        }
        let (key, iv, aad, ct, tag, pt) = unsafe {
            match (
                as_array::<32>(key_ptr),
                as_array::<12>(iv_ptr),
                as_slice(aad_ptr, aad_len),
                as_slice(ct_ptr, ct_len),
                as_array::<16>(tag_ptr),
                as_slice_mut(pt_ptr, ct_len),
            ) {
                (Some(k), Some(v), Some(a), Some(c), Some(t), Some(p)) => (k, v, a, c, t, p),
                _ => return ERR_INVALID_PTR,
            }
        };
        if aes_gcm::aes256_gcm_decrypt(key, iv, aad, ct, tag, pt) { 0 } else { -1 }
    }

    // -----------------------------------------------------------------------
    // X25519 Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_x25519_scalarmult(
        sk_ptr: *const u8,
        pk_ptr: *const u8,
        out_ptr: *mut u8,
    ) -> i32 {
        if !out_disjoint(out_ptr, 32, &[(sk_ptr, 32), (pk_ptr, 32)]) {
            return ERR_INVALID_PTR;
        }
        let (sk, pk, out) = unsafe {
            match (as_array::<32>(sk_ptr), as_array::<32>(pk_ptr), as_array_mut::<32>(out_ptr)) {
                (Some(s), Some(p), Some(o)) => (s, p, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        *out = x25519::x25519_scalarmult(sk, pk);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_x25519_public_key(sk_ptr: *const u8, out_ptr: *mut u8) -> i32 {
        if !out_disjoint(out_ptr, 32, &[(sk_ptr, 32)]) {
            return ERR_INVALID_PTR;
        }
        let (sk, out) = unsafe {
            match (as_array::<32>(sk_ptr), as_array_mut::<32>(out_ptr)) {
                (Some(s), Some(o)) => (s, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        *out = x25519::x25519_public_key(sk);
        0
    }

    // -----------------------------------------------------------------------
    // FIPS 203 ML-KEM-1024 Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_mlkem1024_validate_ek(ek_ptr: *const u8, ek_len: usize) -> i32 {
        let ek = unsafe {
            match as_slice(ek_ptr, ek_len) {
                Some(s) => s,
                None => return 0,
            }
        };
        if mlkem1024::validate_ek(ek) { 1 } else { 0 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mlkem1024_validate_dk(dk_ptr: *const u8, dk_len: usize) -> i32 {
        let dk = unsafe {
            match as_slice(dk_ptr, dk_len) {
                Some(s) => s,
                None => return 0,
            }
        };
        if mlkem1024::validate_dk(dk) { 1 } else { 0 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mlkem1024_keygen_internal(
        d_ptr: *const u8,
        z_ptr: *const u8,
        ek_ptr: *mut u8,
        dk_ptr: *mut u8,
    ) -> i32 {
        let ins = [(d_ptr, 32), (z_ptr, 32)];
        if !out_disjoint(ek_ptr, mlkem1024::EK_BYTES, &ins)
            || !out_disjoint(dk_ptr, mlkem1024::DK_BYTES, &ins)
            || ranges_overlap(ek_ptr as *const u8, mlkem1024::EK_BYTES, dk_ptr as *const u8, mlkem1024::DK_BYTES)
        {
            return ERR_INVALID_PTR;
        }
        let (d, z, ek, dk) = unsafe {
            match (
                as_array::<32>(d_ptr),
                as_array::<32>(z_ptr),
                as_array_mut::<{ mlkem1024::EK_BYTES }>(ek_ptr),
                as_array_mut::<{ mlkem1024::DK_BYTES }>(dk_ptr),
            ) {
                (Some(d), Some(z), Some(e), Some(k)) => (d, z, e, k),
                _ => return ERR_INVALID_PTR,
            }
        };
        mlkem1024::keygen_internal(d, z, ek, dk);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_mlkem1024_encaps_internal(
        ek_ptr: *const u8,
        m_ptr: *const u8,
        ct_ptr: *mut u8,
        ss_ptr: *mut u8,
    ) -> i32 {
        let ins = [(ek_ptr, mlkem1024::EK_BYTES), (m_ptr, 32)];
        if !out_disjoint(ct_ptr, mlkem1024::CT_BYTES, &ins)
            || !out_disjoint(ss_ptr, mlkem1024::SS_BYTES, &ins)
            || ranges_overlap(ct_ptr as *const u8, mlkem1024::CT_BYTES, ss_ptr as *const u8, mlkem1024::SS_BYTES)
        {
            return ERR_INVALID_PTR;
        }
        let (ek, m, ct, ss) = unsafe {
            match (
                as_array::<{ mlkem1024::EK_BYTES }>(ek_ptr),
                as_array::<32>(m_ptr),
                as_array_mut::<{ mlkem1024::CT_BYTES }>(ct_ptr),
                as_array_mut::<{ mlkem1024::SS_BYTES }>(ss_ptr),
            ) {
                (Some(e), Some(m), Some(c), Some(s)) => (e, m, c, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if mlkem1024::encaps_internal(ek, m, ct, ss) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mlkem1024_decaps(
        ct_ptr: *const u8,
        dk_ptr: *const u8,
        ss_ptr: *mut u8,
    ) -> i32 {
        if !out_disjoint(ss_ptr, mlkem1024::SS_BYTES, &[(ct_ptr, mlkem1024::CT_BYTES), (dk_ptr, mlkem1024::DK_BYTES)]) {
            return ERR_INVALID_PTR;
        }
        let (ct, dk, ss) = unsafe {
            match (
                as_array::<{ mlkem1024::CT_BYTES }>(ct_ptr),
                as_array::<{ mlkem1024::DK_BYTES }>(dk_ptr),
                as_array_mut::<{ mlkem1024::SS_BYTES }>(ss_ptr),
            ) {
                (Some(c), Some(d), Some(s)) => (c, d, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if mlkem1024::decapsulate(ct, dk, ss) { 0 } else { -1 }
    }

    // -----------------------------------------------------------------------
    // FIPS 204 ML-DSA-87 Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_mldsa87_keygen_internal(
        seed_ptr: *const u8,
        pk_ptr: *mut u8,
        sk_ptr: *mut u8,
    ) -> i32 {
        let ins = [(seed_ptr, 32)];
        if !out_disjoint(pk_ptr, mldsa87::PK_BYTES, &ins)
            || !out_disjoint(sk_ptr, mldsa87::SK_BYTES, &ins)
            || ranges_overlap(pk_ptr as *const u8, mldsa87::PK_BYTES, sk_ptr as *const u8, mldsa87::SK_BYTES)
        {
            return ERR_INVALID_PTR;
        }
        let (seed, pk, sk) = unsafe {
            match (
                as_array::<32>(seed_ptr),
                as_array_mut::<{ mldsa87::PK_BYTES }>(pk_ptr),
                as_array_mut::<{ mldsa87::SK_BYTES }>(sk_ptr),
            ) {
                (Some(s), Some(p), Some(k)) => (s, p, k),
                _ => return ERR_INVALID_PTR,
            }
        };
        mldsa87::keygen_internal(seed, pk, sk);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_mldsa87_sign_internal(
        sk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        rnd_ptr: *const u8,
        external_mu: i32,
        sig_ptr: *mut u8,
    ) -> i32 {
        let ins = [(sk_ptr, mldsa87::SK_BYTES), (msg_ptr, msg_len), (rnd_ptr, 32)];
        if !out_disjoint(sig_ptr, mldsa87::SIG_BYTES, &ins) {
            return ERR_INVALID_PTR;
        }
        let (sk, msg, rnd, sig) = unsafe {
            match (
                as_array::<{ mldsa87::SK_BYTES }>(sk_ptr),
                as_slice(msg_ptr, msg_len),
                as_array::<32>(rnd_ptr),
                as_array_mut::<{ mldsa87::SIG_BYTES }>(sig_ptr),
            ) {
                (Some(k), Some(m), Some(r), Some(s)) => (k, m, r, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if mldsa87::sign_internal(sk, msg, rnd, external_mu != 0, sig) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mldsa87_sign_pure(
        sk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        ctx_ptr: *const u8,
        ctx_len: usize,
        rnd_ptr: *const u8,
        sig_ptr: *mut u8,
    ) -> i32 {
        let ins = [(sk_ptr, mldsa87::SK_BYTES), (msg_ptr, msg_len), (ctx_ptr, ctx_len), (rnd_ptr, 32)];
        if !out_disjoint(sig_ptr, mldsa87::SIG_BYTES, &ins) {
            return ERR_INVALID_PTR;
        }
        let (sk, msg, ctx, rnd, sig) = unsafe {
            match (
                as_array::<{ mldsa87::SK_BYTES }>(sk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(ctx_ptr, ctx_len),
                as_array::<32>(rnd_ptr),
                as_array_mut::<{ mldsa87::SIG_BYTES }>(sig_ptr),
            ) {
                (Some(k), Some(m), Some(c), Some(r), Some(s)) => (k, m, c, r, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if mldsa87::sign_pure(sk, msg, ctx, rnd, sig) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mldsa87_verify_internal(
        pk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        sig_ptr: *const u8,
        sig_len: usize,
        external_mu: i32,
    ) -> i32 {
        let (pk, msg, sig) = unsafe {
            match (
                as_array::<{ mldsa87::PK_BYTES }>(pk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(sig_ptr, sig_len),
            ) {
                (Some(p), Some(m), Some(s)) => (p, m, s),
                _ => return 0,
            }
        };
        if mldsa87::verify_internal(pk, msg, sig, external_mu != 0) { 1 } else { 0 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_mldsa87_verify_pure(
        pk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        ctx_ptr: *const u8,
        ctx_len: usize,
        sig_ptr: *const u8,
        sig_len: usize,
    ) -> i32 {
        let (pk, msg, ctx, sig) = unsafe {
            match (
                as_array::<{ mldsa87::PK_BYTES }>(pk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(ctx_ptr, ctx_len),
                as_slice(sig_ptr, sig_len),
            ) {
                (Some(p), Some(m), Some(c), Some(s)) => (p, m, c, s),
                _ => return 0,
            }
        };
        if mldsa87::verify_pure(pk, msg, ctx, sig) { 1 } else { 0 }
    }

    // -----------------------------------------------------------------------
    // FIPS 205 SLH-DSA-SHAKE-256s Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_slhdsa256s_keygen_internal(
        sk_seed_ptr: *const u8,
        sk_prf_ptr: *const u8,
        pk_seed_ptr: *const u8,
        pk_ptr: *mut u8,
        sk_ptr: *mut u8,
    ) -> i32 {
        let ins = [(sk_seed_ptr, 32), (sk_prf_ptr, 32), (pk_seed_ptr, 32)];
        if !out_disjoint(pk_ptr, slhdsa256s::PK_BYTES, &ins)
            || !out_disjoint(sk_ptr, slhdsa256s::SK_BYTES, &ins)
            || ranges_overlap(pk_ptr as *const u8, slhdsa256s::PK_BYTES, sk_ptr as *const u8, slhdsa256s::SK_BYTES)
        {
            return ERR_INVALID_PTR;
        }
        let (sk_seed, sk_prf, pk_seed, pk, sk) = unsafe {
            match (
                as_array::<32>(sk_seed_ptr),
                as_array::<32>(sk_prf_ptr),
                as_array::<32>(pk_seed_ptr),
                as_array_mut::<{ slhdsa256s::PK_BYTES }>(pk_ptr),
                as_array_mut::<{ slhdsa256s::SK_BYTES }>(sk_ptr),
            ) {
                (Some(a), Some(b), Some(c), Some(p), Some(k)) => (a, b, c, p, k),
                _ => return ERR_INVALID_PTR,
            }
        };
        slhdsa256s::keygen_internal(sk_seed, sk_prf, pk_seed, pk, sk);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_slhdsa256s_sign_internal(
        sk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        rnd_ptr: *const u8,
        has_rnd: i32,
        sig_ptr: *mut u8,
    ) -> i32 {
        let rnd_len = if has_rnd != 0 { 32 } else { 0 };
        let ins = [(sk_ptr, slhdsa256s::SK_BYTES), (msg_ptr, msg_len), (rnd_ptr, rnd_len)];
        if !out_disjoint(sig_ptr, slhdsa256s::SIG_BYTES, &ins) {
            return ERR_INVALID_PTR;
        }
        let (sk, msg, rnd_opt, sig) = unsafe {
            let rnd = if has_rnd != 0 {
                match as_array::<32>(rnd_ptr) {
                    Some(r) => Some(r),
                    None => return ERR_INVALID_PTR,
                }
            } else {
                None
            };
            match (
                as_array::<{ slhdsa256s::SK_BYTES }>(sk_ptr),
                as_slice(msg_ptr, msg_len),
                as_array_mut::<{ slhdsa256s::SIG_BYTES }>(sig_ptr),
            ) {
                (Some(k), Some(m), Some(s)) => (k, m, rnd, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if slhdsa256s::sign_internal(sk, msg, rnd_opt, sig) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_slhdsa256s_sign_pure(
        sk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        ctx_ptr: *const u8,
        ctx_len: usize,
        rnd_ptr: *const u8,
        has_rnd: i32,
        sig_ptr: *mut u8,
    ) -> i32 {
        let rnd_len = if has_rnd != 0 { 32 } else { 0 };
        let ins = [
            (sk_ptr, slhdsa256s::SK_BYTES),
            (msg_ptr, msg_len),
            (ctx_ptr, ctx_len),
            (rnd_ptr, rnd_len),
        ];
        if !out_disjoint(sig_ptr, slhdsa256s::SIG_BYTES, &ins) {
            return ERR_INVALID_PTR;
        }
        let (sk, msg, ctx, rnd_opt, sig) = unsafe {
            let rnd = if has_rnd != 0 {
                match as_array::<32>(rnd_ptr) {
                    Some(r) => Some(r),
                    None => return ERR_INVALID_PTR,
                }
            } else {
                None
            };
            match (
                as_array::<{ slhdsa256s::SK_BYTES }>(sk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(ctx_ptr, ctx_len),
                as_array_mut::<{ slhdsa256s::SIG_BYTES }>(sig_ptr),
            ) {
                (Some(k), Some(m), Some(c), Some(s)) => (k, m, c, rnd, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        if slhdsa256s::sign_pure(sk, msg, ctx, rnd_opt, sig) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_slhdsa256s_verify_internal(
        pk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        sig_ptr: *const u8,
        sig_len: usize,
    ) -> i32 {
        let (pk, msg, sig) = unsafe {
            match (
                as_array::<{ slhdsa256s::PK_BYTES }>(pk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(sig_ptr, sig_len),
            ) {
                (Some(p), Some(m), Some(s)) => (p, m, s),
                _ => return 0,
            }
        };
        if slhdsa256s::verify_internal(pk, msg, sig) { 1 } else { 0 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_slhdsa256s_verify_pure(
        pk_ptr: *const u8,
        msg_ptr: *const u8,
        msg_len: usize,
        ctx_ptr: *const u8,
        ctx_len: usize,
        sig_ptr: *const u8,
        sig_len: usize,
    ) -> i32 {
        let (pk, msg, ctx, sig) = unsafe {
            match (
                as_array::<{ slhdsa256s::PK_BYTES }>(pk_ptr),
                as_slice(msg_ptr, msg_len),
                as_slice(ctx_ptr, ctx_len),
                as_slice(sig_ptr, sig_len),
            ) {
                (Some(p), Some(m), Some(c), Some(s)) => (p, m, c, s),
                _ => return 0,
            }
        };
        if slhdsa256s::verify_pure(pk, msg, ctx, sig) { 1 } else { 0 }
    }

    // -----------------------------------------------------------------------
    // Sponge DRBG Exports (Single-Threaded WASM Global + Caller-Owned Native)
    // -----------------------------------------------------------------------

    static mut GLOBAL_DRBG: keccak::SpongeDrbg = keccak::SpongeDrbg::new();

    #[no_mangle]
    pub extern "C" fn wasm_drbg_reseed(
        entropy_ptr: *const u8,
        entropy_len: usize,
        pers_ptr: *const u8,
        pers_len: usize,
    ) -> i32 {
        let (entropy, pers) = unsafe {
            match (as_slice(entropy_ptr, entropy_len), as_slice(pers_ptr, pers_len)) {
                (Some(e), Some(p)) => (e, p),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe {
            let drbg = &mut *core::ptr::addr_of_mut!(GLOBAL_DRBG);
            drbg.reseed(entropy, pers);
        }
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_drbg_generate(
        extra_ptr: *const u8,
        extra_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_len, &[(extra_ptr, extra_len)]) {
            return ERR_INVALID_PTR;
        }
        let (extra, out) = unsafe {
            match (as_slice(extra_ptr, extra_len), as_slice_mut(out_ptr, out_len)) {
                (Some(e), Some(o)) => (e, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        let ok = unsafe {
            let drbg = &mut *core::ptr::addr_of_mut!(GLOBAL_DRBG);
            drbg.generate(extra, out)
        };
        if ok { 0 } else { -1 }
    }

    /// Byte size required for a caller-owned thread-safe `SpongeDrbg` state.
    #[no_mangle]
    pub extern "C" fn pqc_drbg_state_size() -> usize {
        core::mem::size_of::<keccak::SpongeDrbg>()
    }

    /// Initialize/reseed a caller-owned `SpongeDrbg` (safe for multi-threaded native use).
    #[no_mangle]
    pub extern "C" fn pqc_drbg_reseed_ctx(
        state_ptr: *mut keccak::SpongeDrbg,
        entropy_ptr: *const u8,
        entropy_len: usize,
        pers_ptr: *const u8,
        pers_len: usize,
    ) -> i32 {
        if state_ptr.is_null() || (state_ptr as usize) % core::mem::align_of::<keccak::SpongeDrbg>() != 0 {
            return ERR_INVALID_PTR;
        }
        let state_bytes = core::mem::size_of::<keccak::SpongeDrbg>();
        if !out_disjoint(state_ptr as *mut u8, state_bytes, &[(entropy_ptr, entropy_len), (pers_ptr, pers_len)]) {
            return ERR_INVALID_PTR;
        }
        let (entropy, pers) = unsafe {
            match (as_slice(entropy_ptr, entropy_len), as_slice(pers_ptr, pers_len)) {
                (Some(e), Some(p)) => (e, p),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe {
            (*state_ptr).reseed(entropy, pers);
        }
        0
    }

    /// Generate bytes from a caller-owned `SpongeDrbg` (thread-safe when each thread owns its state).
    #[no_mangle]
    pub extern "C" fn pqc_drbg_generate_ctx(
        state_ptr: *mut keccak::SpongeDrbg,
        extra_ptr: *const u8,
        extra_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if state_ptr.is_null() || (state_ptr as usize) % core::mem::align_of::<keccak::SpongeDrbg>() != 0 {
            return ERR_INVALID_PTR;
        }
        let state_bytes = core::mem::size_of::<keccak::SpongeDrbg>();
        if !out_disjoint(out_ptr, out_len, &[(extra_ptr, extra_len), (state_ptr as *const u8, state_bytes)])
            || ranges_overlap(state_ptr as *const u8, state_bytes, extra_ptr, extra_len)
        {
            return ERR_INVALID_PTR;
        }
        let (extra, out) = unsafe {
            match (as_slice(extra_ptr, extra_len), as_slice_mut(out_ptr, out_len)) {
                (Some(e), Some(o)) => (e, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        let ok = unsafe { (*state_ptr).generate(extra, out) };
        if ok { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn pqc_drbg_zeroize_ctx(state_ptr: *mut keccak::SpongeDrbg) -> i32 {
        if state_ptr.is_null() || (state_ptr as usize) % core::mem::align_of::<keccak::SpongeDrbg>() != 0 {
            return ERR_INVALID_PTR;
        }
        unsafe { (*state_ptr).zeroize() };
        0
    }

    // -----------------------------------------------------------------------
    // APQW v1 Single-Shot Vault Exports
    // -----------------------------------------------------------------------

    #[no_mangle]
    pub extern "C" fn wasm_hybrid_keygen_internal(
        seed96_ptr: *const u8,
        pk_ptr: *mut u8,
        sk_ptr: *mut u8,
    ) -> i32 {
        let ins = [(seed96_ptr, 96)];
        if !out_disjoint(pk_ptr, envelope::HYBRID_PK_BYTES, &ins)
            || !out_disjoint(sk_ptr, envelope::HYBRID_SK_BYTES, &ins)
            || ranges_overlap(
                pk_ptr as *const u8,
                envelope::HYBRID_PK_BYTES,
                sk_ptr as *const u8,
                envelope::HYBRID_SK_BYTES,
            )
        {
            return ERR_INVALID_PTR;
        }
        let (seed, pk, sk) = unsafe {
            match (
                as_array::<96>(seed96_ptr),
                as_array_mut::<{ envelope::HYBRID_PK_BYTES }>(pk_ptr),
                as_array_mut::<{ envelope::HYBRID_SK_BYTES }>(sk_ptr),
            ) {
                (Some(s), Some(p), Some(k)) => (s, p, k),
                _ => return ERR_INVALID_PTR,
            }
        };
        envelope::hybrid_keygen_internal(seed, pk, sk);
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_vault_seal(
        suite: u8,
        pk_ptr: *const u8,
        pk_len: usize,
        pt_ptr: *const u8,
        pt_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        rand64_ptr: *const u8,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32 {
        let ins = [(pk_ptr, pk_len), (pt_ptr, pt_len), (aad_ptr, aad_len), (rand64_ptr, 64)];
        if !out_disjoint(out_ptr, out_cap, &ins) {
            return ERR_INVALID_PTR;
        }
        let (pk, pt, aad, rand64, out) = unsafe {
            match (
                as_slice(pk_ptr, pk_len),
                as_slice(pt_ptr, pt_len),
                as_slice(aad_ptr, aad_len),
                as_array::<64>(rand64_ptr),
                as_slice_mut(out_ptr, out_cap),
            ) {
                (Some(k), Some(p), Some(a), Some(r), Some(o)) => (k, p, a, r, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        envelope::vault_seal(suite, pk, pt, aad, rand64, out)
    }

    #[no_mangle]
    pub extern "C" fn wasm_vault_open(
        expected_suite: u8,
        sk_ptr: *const u8,
        sk_len: usize,
        env_ptr: *const u8,
        env_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32 {
        let ins = [(sk_ptr, sk_len), (env_ptr, env_len), (aad_ptr, aad_len)];
        if !out_disjoint(out_ptr, out_cap, &ins) {
            return ERR_INVALID_PTR;
        }
        let (sk, env, aad, out) = unsafe {
            match (
                as_slice(sk_ptr, sk_len),
                as_slice(env_ptr, env_len),
                as_slice(aad_ptr, aad_len),
                as_slice_mut(out_ptr, out_cap),
            ) {
                (Some(k), Some(e), Some(a), Some(o)) => (k, e, a, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        envelope::vault_open(expected_suite, sk, env, aad, out)
    }

    // -----------------------------------------------------------------------
    // APQS v1 Chunked Streaming AEAD Exports (Arbitrary File Sizes)
    // -----------------------------------------------------------------------

    static mut STREAM_STATE: envelope::StreamCipher = envelope::StreamCipher::new_inactive();

    #[no_mangle]
    pub extern "C" fn wasm_stream_seal_init(
        suite: u8,
        pk_ptr: *const u8,
        pk_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        rand64_ptr: *const u8,
        hdr_out_ptr: *mut u8,
        hdr_out_cap: usize,
    ) -> i32 {
        let ins = [(pk_ptr, pk_len), (aad_ptr, aad_len), (rand64_ptr, 64)];
        if !out_disjoint(hdr_out_ptr, hdr_out_cap, &ins) {
            return ERR_INVALID_PTR;
        }
        let (pk, aad, rand64, hdr_out) = unsafe {
            match (
                as_slice(pk_ptr, pk_len),
                as_slice(aad_ptr, aad_len),
                as_array::<64>(rand64_ptr),
                as_slice_mut(hdr_out_ptr, hdr_out_cap),
            ) {
                (Some(k), Some(a), Some(r), Some(o)) => (k, a, r, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe { (*core::ptr::addr_of_mut!(STREAM_STATE)).init_seal(suite, pk, aad, rand64, hdr_out) }
    }

    #[no_mangle]
    pub extern "C" fn wasm_stream_seal_chunk(
        pt_ptr: *const u8,
        pt_len: usize,
        is_final: i32,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_cap, &[(pt_ptr, pt_len)]) {
            return ERR_INVALID_PTR;
        }
        let (pt, out) = unsafe {
            match (as_slice(pt_ptr, pt_len), as_slice_mut(out_ptr, out_cap)) {
                (Some(p), Some(o)) => (p, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe { (*core::ptr::addr_of_mut!(STREAM_STATE)).seal_chunk(pt, is_final != 0, out) }
    }

    #[no_mangle]
    pub extern "C" fn wasm_stream_open_init(
        expected_suite: u8,
        sk_ptr: *const u8,
        sk_len: usize,
        hdr_ptr: *const u8,
        hdr_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
    ) -> i32 {
        let (sk, hdr, aad) = unsafe {
            match (
                as_slice(sk_ptr, sk_len),
                as_slice(hdr_ptr, hdr_len),
                as_slice(aad_ptr, aad_len),
            ) {
                (Some(k), Some(h), Some(a)) => (k, h, a),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe { (*core::ptr::addr_of_mut!(STREAM_STATE)).init_open(expected_suite, sk, hdr, aad) }
    }

    #[no_mangle]
    pub extern "C" fn wasm_stream_open_chunk(
        ct_ptr: *const u8,
        ct_len: usize,
        is_final: i32,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32 {
        if !out_disjoint(out_ptr, out_cap, &[(ct_ptr, ct_len)]) {
            return ERR_INVALID_PTR;
        }
        let (ct_buf, out) = unsafe {
            match (as_slice(ct_ptr, ct_len), as_slice_mut(out_ptr, out_cap)) {
                (Some(c), Some(o)) => (c, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        unsafe { (*core::ptr::addr_of_mut!(STREAM_STATE)).open_chunk(ct_buf, is_final != 0, out) }
    }

    #[no_mangle]
    pub extern "C" fn wasm_stream_reset() {
        unsafe { (*core::ptr::addr_of_mut!(STREAM_STATE)).zeroize() };
    }

    // -----------------------------------------------------------------------
    // Opaque In-WASM Secret Key Slots (Secret Keys Never Touch JS GC Heap)
    // -----------------------------------------------------------------------

    pub const MAX_KEY_SLOTS: usize = 8;
    const SLOT_EMPTY: u8 = 0;
    const SLOT_MLKEM1024_DK: u8 = 1;
    const SLOT_HYBRID_SK: u8 = 2;
    const SLOT_MLDSA87_SK: u8 = 3;

    struct KeySlot {
        kind: u8,
        len: usize,
        data: [u8; mldsa87::SK_BYTES],
    }

    impl KeySlot {
        const fn empty() -> Self {
            Self {
                kind: SLOT_EMPTY,
                len: 0,
                data: [0u8; mldsa87::SK_BYTES],
            }
        }
        fn wipe(&mut self) {
            ct::ct_zeroize(&mut self.data);
            self.kind = SLOT_EMPTY;
            self.len = 0;
        }
    }

    static mut KEY_SLOTS: [KeySlot; MAX_KEY_SLOTS] = [
        KeySlot::empty(), KeySlot::empty(), KeySlot::empty(), KeySlot::empty(),
        KeySlot::empty(), KeySlot::empty(), KeySlot::empty(), KeySlot::empty(),
    ];

    /// Generate an ML-KEM-1024 or Hybrid keypair whose secret key stays inside WASM slot `slot_id`.
    /// Only the public key is copied into `pk_out_ptr`.
    #[no_mangle]
    pub extern "C" fn wasm_slot_keygen_vault(
        slot_id: usize,
        suite: u8,
        seed96_ptr: *const u8,
        pk_out_ptr: *mut u8,
        pk_out_cap: usize,
    ) -> i32 {
        if slot_id >= MAX_KEY_SLOTS {
            return ERR_INVALID_SLOT;
        }
        if !out_disjoint(pk_out_ptr, pk_out_cap, &[(seed96_ptr, 96)]) {
            return ERR_INVALID_PTR;
        }
        let (seed96, pk_out) = unsafe {
            match (as_array::<96>(seed96_ptr), as_slice_mut(pk_out_ptr, pk_out_cap)) {
                (Some(s), Some(p)) => (s, p),
                _ => return ERR_INVALID_PTR,
            }
        };
        let slot = unsafe { &mut (*core::ptr::addr_of_mut!(KEY_SLOTS))[slot_id] };
        slot.wipe();
        if suite == envelope::SUITE_PURE_MLKEM1024 {
            if pk_out.len() < mlkem1024::EK_BYTES {
                return -2;
            }
            let mut d = [0u8; 32];
            let mut z = [0u8; 32];
            ct::copy_bytes(&mut d, &seed96[0..32]);
            ct::copy_bytes(&mut z, &seed96[32..64]);
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            let mut dk = [0u8; mlkem1024::DK_BYTES];
            mlkem1024::keygen_internal(&d, &z, &mut ek, &mut dk);
            ct::ct_zeroize(&mut d);
            ct::ct_zeroize(&mut z);
            ct::copy_bytes(&mut pk_out[0..mlkem1024::EK_BYTES], &ek);
            ct::copy_bytes(&mut slot.data[0..mlkem1024::DK_BYTES], &dk);
            ct::ct_zeroize(&mut dk);
            slot.kind = SLOT_MLKEM1024_DK;
            slot.len = mlkem1024::DK_BYTES;
            mlkem1024::EK_BYTES as i32
        } else if suite == envelope::SUITE_HYBRID_X25519_MLKEM1024 {
            if pk_out.len() < envelope::HYBRID_PK_BYTES {
                return -2;
            }
            let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
            let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
            envelope::hybrid_keygen_internal(seed96, &mut pk, &mut sk);
            ct::copy_bytes(&mut pk_out[0..envelope::HYBRID_PK_BYTES], &pk);
            ct::copy_bytes(&mut slot.data[0..envelope::HYBRID_SK_BYTES], &sk);
            ct::ct_zeroize(&mut sk);
            slot.kind = SLOT_HYBRID_SK;
            slot.len = envelope::HYBRID_SK_BYTES;
            envelope::HYBRID_PK_BYTES as i32
        } else {
            -1
        }
    }

    /// Generate an ML-DSA-87 keypair whose secret key stays inside WASM slot `slot_id`.
    #[no_mangle]
    pub extern "C" fn wasm_slot_keygen_mldsa87(
        slot_id: usize,
        seed32_ptr: *const u8,
        pk_out_ptr: *mut u8,
    ) -> i32 {
        if slot_id >= MAX_KEY_SLOTS {
            return ERR_INVALID_SLOT;
        }
        if !out_disjoint(pk_out_ptr, mldsa87::PK_BYTES, &[(seed32_ptr, 32)]) {
            return ERR_INVALID_PTR;
        }
        let (seed, pk_out) = unsafe {
            match (as_array::<32>(seed32_ptr), as_array_mut::<{ mldsa87::PK_BYTES }>(pk_out_ptr)) {
                (Some(s), Some(p)) => (s, p),
                _ => return ERR_INVALID_PTR,
            }
        };
        let slot = unsafe { &mut (*core::ptr::addr_of_mut!(KEY_SLOTS))[slot_id] };
        slot.wipe();
        let mut sk = [0u8; mldsa87::SK_BYTES];
        mldsa87::keygen_internal(seed, pk_out, &mut sk);
        ct::copy_bytes(&mut slot.data, &sk);
        ct::ct_zeroize(&mut sk);
        slot.kind = SLOT_MLDSA87_SK;
        slot.len = mldsa87::SK_BYTES;
        mldsa87::PK_BYTES as i32
    }

    /// Open an APQW v1 vault using the secret key sealed inside `slot_id`.
    #[no_mangle]
    pub extern "C" fn wasm_slot_vault_open(
        slot_id: usize,
        expected_suite: u8,
        env_ptr: *const u8,
        env_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32 {
        if slot_id >= MAX_KEY_SLOTS {
            return ERR_INVALID_SLOT;
        }
        if !out_disjoint(out_ptr, out_cap, &[(env_ptr, env_len), (aad_ptr, aad_len)]) {
            return ERR_INVALID_PTR;
        }
        let (env, aad, out) = unsafe {
            match (
                as_slice(env_ptr, env_len),
                as_slice(aad_ptr, aad_len),
                as_slice_mut(out_ptr, out_cap),
            ) {
                (Some(e), Some(a), Some(o)) => (e, a, o),
                _ => return ERR_INVALID_PTR,
            }
        };
        let slot = unsafe { &(*core::ptr::addr_of!(KEY_SLOTS))[slot_id] };
        let expected_kind = match expected_suite {
            envelope::SUITE_PURE_MLKEM1024 => SLOT_MLKEM1024_DK,
            envelope::SUITE_HYBRID_X25519_MLKEM1024 => SLOT_HYBRID_SK,
            _ => return -3,
        };
        if slot.kind != expected_kind {
            ct::ct_zeroize(out);
            return ERR_INVALID_SLOT;
        }
        envelope::vault_open(expected_suite, &slot.data[0..slot.len], env, aad, out)
    }

    /// Sign a message with ML-DSA-87 using the secret key sealed inside `slot_id`.
    #[no_mangle]
    pub extern "C" fn wasm_slot_mldsa87_sign_pure(
        slot_id: usize,
        msg_ptr: *const u8,
        msg_len: usize,
        ctx_ptr: *const u8,
        ctx_len: usize,
        rnd_ptr: *const u8,
        sig_ptr: *mut u8,
    ) -> i32 {
        if slot_id >= MAX_KEY_SLOTS {
            return ERR_INVALID_SLOT;
        }
        if !out_disjoint(sig_ptr, mldsa87::SIG_BYTES, &[(msg_ptr, msg_len), (ctx_ptr, ctx_len), (rnd_ptr, 32)]) {
            return ERR_INVALID_PTR;
        }
        let (msg, ctx, rnd, sig) = unsafe {
            match (
                as_slice(msg_ptr, msg_len),
                as_slice(ctx_ptr, ctx_len),
                as_array::<32>(rnd_ptr),
                as_array_mut::<{ mldsa87::SIG_BYTES }>(sig_ptr),
            ) {
                (Some(m), Some(c), Some(r), Some(s)) => (m, c, r, s),
                _ => return ERR_INVALID_PTR,
            }
        };
        let slot = unsafe { &(*core::ptr::addr_of!(KEY_SLOTS))[slot_id] };
        if slot.kind != SLOT_MLDSA87_SK {
            return ERR_INVALID_SLOT;
        }
        if mldsa87::sign_pure(&slot.data, msg, ctx, rnd, sig) { 0 } else { -1 }
    }

    #[no_mangle]
    pub extern "C" fn wasm_slot_destroy(slot_id: usize) -> i32 {
        if slot_id >= MAX_KEY_SLOTS {
            return ERR_INVALID_SLOT;
        }
        unsafe { (*core::ptr::addr_of_mut!(KEY_SLOTS))[slot_id].wipe() };
        0
    }

    #[no_mangle]
    pub extern "C" fn wasm_slot_wipe_all() {
        let mut i = 0;
        while i < MAX_KEY_SLOTS {
            unsafe { (*core::ptr::addr_of_mut!(KEY_SLOTS))[i].wipe() };
            i += 1;
        }
    }
}

#[cfg(feature = "ffi")]
pub use ffi::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rigidity_all_six_pillars() {
        let mask = rigidity::verify_parameter_rigidity();
        assert_eq!(mask, 0x3f, "All 6 parameter rigidity pillars must pass");
    }

    #[test]
    fn test_exhaustive_mlkem_compress_division_free() {
        for d in [1u32, 5, 11] {
            for x in 0u16..3329 {
                let got = mlkem1024::compress_d(x, d);
                let exact = ((((x as u64) << d) + 1664) / 3329) & ((1u64 << d) - 1);
                assert_eq!(got as u64, exact, "compress_d mismatch at x={x}, d={d}");
            }
        }
    }

    #[test]
    fn test_exhaustive_mldsa_decompose_division_free() {
        let q = mldsa87::Q;
        let g2 = mldsa87::GAMMA2;
        for r in 0..q {
            let (r1, r0) = mldsa87::decompose(r);
            let mut r0_ref = r % (2 * g2);
            if r0_ref > g2 {
                r0_ref -= 2 * g2;
            }
            let r1_ref = if r - r0_ref == q - 1 {
                r0_ref -= 1;
                0
            } else {
                (r - r0_ref) / (2 * g2)
            };
            assert_eq!((r1, r0), (r1_ref, r0_ref), "decompose mismatch at r={r}");
        }
    }

    #[test]
    fn test_mldsa87_fault_hardened_and_vault_e2e() {
        let seed = [0x5Au8; 32];
        let mut pk = [0u8; mldsa87::PK_BYTES];
        let mut sk = [0u8; mldsa87::SK_BYTES];
        mldsa87::keygen_internal(&seed, &mut pk, &mut sk);
        let mut sig = [0u8; mldsa87::SIG_BYTES];
        assert!(mldsa87::sign_pure_verified(&pk, &sk, b"state-level", b"ctx", &[0u8; 32], &mut sig));
        assert!(mldsa87::verify_pure(&pk, b"state-level", b"ctx", &sig));
        sig[100] ^= 1;
        assert!(!mldsa87::verify_pure(&pk, b"state-level", b"ctx", &sig));
    }

    #[test]
    fn test_mlkem_validate_dk_rejects_corrupt_ek_modulus() {
        let mut ek = [0u8; mlkem1024::EK_BYTES];
        let mut dk = [0u8; mlkem1024::DK_BYTES];
        mlkem1024::keygen_internal(&[0x11u8; 32], &[0x22u8; 32], &mut ek, &mut dk);
        assert!(mlkem1024::validate_dk(&dk));
        // Set first 12-bit coefficient of embedded ek to 4095 (>= 3329) AND recompute H(ek)
        let ek_off = 384 * mlkem1024::K;
        dk[ek_off] = 0xFF;
        dk[ek_off + 1] |= 0x0F;
        let forged_h = keccak::sha3_256(&dk[ek_off..ek_off + mlkem1024::EK_BYTES]);
        ct::copy_bytes(&mut dk[ek_off + mlkem1024::EK_BYTES..ek_off + mlkem1024::EK_BYTES + 32], &forged_h);
        // Must STILL be rejected because embedded ek has coefficient >= Q
        assert!(!mlkem1024::validate_dk(&dk));
    }

    #[test]
    fn test_sponge_drbg_ratchet_and_determinism() {
        let mut d1 = keccak::SpongeDrbg::new();
        let mut d2 = keccak::SpongeDrbg::new();
        assert!(!d1.generate(&[], &mut [0u8; 32]));
        d1.reseed(b"os-entropy-32-bytes-0123456789ab", b"domain-A");
        d2.reseed(b"os-entropy-32-bytes-0123456789ab", b"domain-A");
        let mut o1 = [0u8; 64];
        let mut o2 = [0u8; 64];
        let mut o3 = [0u8; 64];
        assert!(d1.generate(b"hedge", &mut o1));
        assert!(d2.generate(b"hedge", &mut o2));
        assert_eq!(o1, o2);
        assert!(d1.generate(b"hedge", &mut o3));
        assert_ne!(o1, o3);
    }

    #[test]
    fn test_aes256_gcm_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let aad = b"header";
        let pt = b"secret post-quantum payload";
        let mut ct = [0u8; 27];
        let mut tag = [0u8; 16];
        assert!(aes_gcm::aes256_gcm_encrypt(&key, &iv, aad, pt, &mut ct, &mut tag));
        let mut out = [0u8; 27];
        assert!(aes_gcm::aes256_gcm_decrypt(&key, &iv, aad, &ct, &tag, &mut out));
        assert_eq!(&out, pt);
        tag[0] ^= 1;
        assert!(!aes_gcm::aes256_gcm_decrypt(&key, &iv, aad, &ct, &tag, &mut out));
        assert_eq!(out, [0u8; 27]);
    }

    #[test]
    fn test_vault_opaque_auth_error_codes() {
        let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
        let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
        envelope::hybrid_keygen_internal(&[0x33u8; 96], &mut pk, &mut sk);
        let mut env = [0u8; 2048];
        let len = envelope::vault_seal(
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            &pk,
            b"hello opaque errors",
            b"aad",
            &[0x77u8; 64],
            &mut env,
        );
        assert!(len > 0);
        let env_len = len as usize;
        let mut out = [0u8; 64];

        // 1. Low-order X25519 ephemeral key (all zeros)
        let mut bad_x = env;
        for b in &mut bad_x[envelope::HEADER_BYTES..envelope::HEADER_BYTES + 32] {
            *b = 0;
        }
        let rc1 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_x[..env_len], b"aad", &mut out);

        // 2. Tampered commitment tag
        let mut bad_commit = env;
        bad_commit[env_len - 1] ^= 1;
        let rc2 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_commit[..env_len], b"aad", &mut out);

        // 3. Tampered ciphertext body
        let mut bad_ct = env;
        bad_ct[envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES] ^= 1;
        let rc3 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_ct[..env_len], b"aad", &mut out);

        assert_eq!(rc1, envelope::ERR_AUTH_FAILED);
        assert_eq!(rc2, envelope::ERR_AUTH_FAILED);
        assert_eq!(rc3, envelope::ERR_AUTH_FAILED);
    }

    #[test]
    fn test_apqs_stream_roundtrip_and_reorder_rejection() {
        for &suite in &[envelope::SUITE_PURE_MLKEM1024, envelope::SUITE_HYBRID_X25519_MLKEM1024] {
            let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
            let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
            let (pk_slice, sk_slice): (&[u8], &[u8]) = if suite == envelope::SUITE_PURE_MLKEM1024 {
                let mut ek = [0u8; mlkem1024::EK_BYTES];
                let mut dk = [0u8; mlkem1024::DK_BYTES];
                mlkem1024::keygen_internal(&[0x12u8; 32], &[0x34u8; 32], &mut ek, &mut dk);
                pk[..mlkem1024::EK_BYTES].copy_from_slice(&ek);
                sk[..mlkem1024::DK_BYTES].copy_from_slice(&dk);
                (&pk[..mlkem1024::EK_BYTES], &sk[..mlkem1024::DK_BYTES])
            } else {
                envelope::hybrid_keygen_internal(&[0x56u8; 96], &mut pk, &mut sk);
                (&pk[..], &sk[..])
            };

            let mut seal = envelope::StreamCipher::new_inactive();
            let mut hdr = [0u8; envelope::STREAM_HYBRID_HEADER_BYTES];
            let hdr_len = seal.init_seal(suite, pk_slice, b"file-aad", &[0x99u8; 64], &mut hdr);
            assert!(hdr_len > 0);

            let mut c0 = [0u8; 64];
            let mut c1 = [0u8; 64];
            let n0 = seal.seal_chunk(b"chunk-zero-payload", false, &mut c0);
            let n1 = seal.seal_chunk(b"chunk-one-final!", true, &mut c1);
            assert_eq!(n0, (18 + 16) as i32);
            assert_eq!(n1, (16 + 16) as i32);
            // Reuse after final chunk must fail
            assert!(seal.seal_chunk(b"extra", true, &mut c0) < 0);

            // Valid open
            let mut open = envelope::StreamCipher::new_inactive();
            assert_eq!(open.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
            let mut p0 = [0u8; 64];
            let mut p1 = [0u8; 64];
            assert_eq!(open.open_chunk(&c0[..n0 as usize], false, &mut p0), 18);
            assert_eq!(&p0[..18], b"chunk-zero-payload");
            assert_eq!(open.open_chunk(&c1[..n1 as usize], true, &mut p1), 16);
            assert_eq!(&p1[..16], b"chunk-one-final!");

            // Truncation attack (treating c0 as final) must fail
            let mut open_trunc = envelope::StreamCipher::new_inactive();
            assert_eq!(open_trunc.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
            assert_eq!(open_trunc.open_chunk(&c0[..n0 as usize], true, &mut p0), envelope::ERR_AUTH_FAILED);

            // Reorder attack (c1 before c0) must fail
            let mut open_reord = envelope::StreamCipher::new_inactive();
            assert_eq!(open_reord.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
            assert_eq!(open_reord.open_chunk(&c1[..n1 as usize], false, &mut p0), envelope::ERR_AUTH_FAILED);
        }
    }

    #[cfg(feature = "ffi")]
    #[test]
    fn test_ffi_null_overlap_and_slots() {
        let mut buf = [0xAAu8; 128];
        // Null output rejected
        assert_eq!(wasm_sha3_256(buf.as_ptr(), 32, core::ptr::null_mut()), ERR_INVALID_PTR);
        // Overlapping input/output rejected (prevents Rust aliasing UB)
        assert_eq!(wasm_sha3_256(buf.as_ptr(), 64, buf.as_mut_ptr()), ERR_INVALID_PTR);
        // Valid disjoint call succeeds
        let mut out = [0u8; 32];
        assert_eq!(wasm_sha3_256(buf.as_ptr(), 64, out.as_mut_ptr()), 0);
        // Zero-length null input is safe (does not pass null to from_raw_parts)
        assert_eq!(wasm_sha3_256(core::ptr::null(), 0, out.as_mut_ptr()), 0);
        assert_eq!(out, keccak::sha3_256(b""));

        // Opaque key slot roundtrip
        let seed = [0x44u8; 96];
        let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
        assert_eq!(
            wasm_slot_keygen_vault(0, envelope::SUITE_HYBRID_X25519_MLKEM1024, seed.as_ptr(), pk.as_mut_ptr(), pk.len()),
            envelope::HYBRID_PK_BYTES as i32
        );
        let mut env = [0u8; 2048];
        let pt = b"sealed to opaque wasm slot";
        let env_len = envelope::vault_seal(
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            &pk,
            pt,
            b"ctx",
            &[0x88u8; 64],
            &mut env,
        );
        assert!(env_len > 0);
        let mut dec = [0u8; 64];
        assert_eq!(
            wasm_slot_vault_open(
                0,
                envelope::SUITE_HYBRID_X25519_MLKEM1024,
                env.as_ptr(),
                env_len as usize,
                b"ctx".as_ptr(),
                3,
                dec.as_mut_ptr(),
                dec.len(),
            ),
            pt.len() as i32
        );
        assert_eq!(&dec[..pt.len()], pt);
        assert_eq!(wasm_slot_destroy(0), 0);
        // Destroyed slot must reject open
        assert_eq!(
            wasm_slot_vault_open(
                0,
                envelope::SUITE_HYBRID_X25519_MLKEM1024,
                env.as_ptr(),
                env_len as usize,
                b"ctx".as_ptr(),
                3,
                dec.as_mut_ptr(),
                dec.len(),
            ),
            ERR_INVALID_SLOT
        );
    }

    #[test]
    fn test_secret_types_ct_ops() {
        let a = secret::SecretI32::new(-12345);
        let b = secret::SecretI32::new(12345);
        assert_eq!(a.ct_abs().declassify(), 12345);
        assert_eq!(b.ct_abs().declassify(), 12345);
        let eq = secret::SecretU32::new(7).ct_eq(secret::SecretU32::new(7));
        assert!(eq.declassify_bool());
        let lt = secret::SecretU32::new(5).ct_lt(secret::SecretU32::new(9));
        assert!(lt.declassify_bool());
    }

    #[test]
    fn test_simd_vs_scalar_aes256_gcm_bit_exact() {
        let mut drbg = keccak::SpongeDrbg::new();
        drbg.reseed(b"simd-diff-aes-seed-32-bytes-0001", b"aes-diff");
        for &len in &[0usize, 1, 7, 15, 16, 17, 31, 32, 48, 63, 64, 65, 127, 128, 255, 513, 1024, 4096] {
            let mut key = [0u8; 32];
            let mut iv = [0u8; 12];
            let mut aad = [0u8; 37];
            drbg.generate(&[], &mut key);
            drbg.generate(&[], &mut iv);
            drbg.generate(&[], &mut aad);
            let mut pt = vec![0u8; len];
            if len > 0 {
                drbg.generate(&[], &mut pt);
            }
            let mut ct_simd = vec![0u8; len];
            let mut ct_scalar = vec![0u8; len];
            let mut tag_simd = [0u8; 16];
            let mut tag_scalar = [0u8; 16];

            assert!(aes_gcm::aes256_gcm_encrypt(&key, &iv, &aad[..len % 37], &pt, &mut ct_simd, &mut tag_simd));
            assert!(aes_gcm::aes256_gcm_encrypt_scalar(&key, &iv, &aad[..len % 37], &pt, &mut ct_scalar, &mut tag_scalar));
            assert_eq!(ct_simd, ct_scalar, "AES-GCM CT mismatch at len={len}");
            assert_eq!(tag_simd, tag_scalar, "AES-GCM tag mismatch at len={len}");

            let mut dec_simd = vec![0u8; len];
            let mut dec_scalar = vec![0u8; len];
            assert!(aes_gcm::aes256_gcm_decrypt(&key, &iv, &aad[..len % 37], &ct_simd, &tag_simd, &mut dec_simd));
            assert!(aes_gcm::aes256_gcm_decrypt_scalar(&key, &iv, &aad[..len % 37], &ct_scalar, &tag_scalar, &mut dec_scalar));
            assert_eq!(dec_simd, pt);
            assert_eq!(dec_scalar, pt);
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ct_u32_ops_exact() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let cond: u32 = kani::any::<u32>() & 1;
        assert_eq!(ct::ct_nz_u32(a), if a != 0 { 1 } else { 0 });
        assert_eq!(ct::ct_eq_u32(a, b), if a == b { 1 } else { 0 });
        assert_eq!(ct::ct_ult_u32(a, b), if a < b { 1 } else { 0 });
        assert_eq!(ct::ct_select_u32(cond, a, b), if cond == 1 { a } else { b });
    }

    #[kani::proof]
    fn kani_ct_abs_i32_exact() {
        let x: i32 = kani::any();
        assert_eq!(ct::ct_abs_i32(x), x.unsigned_abs());
    }

    #[kani::proof]
    fn kani_ct_eq_and_select_bytes() {
        let a: [u8; 8] = kani::any();
        let b: [u8; 8] = kani::any();
        let c: u8 = kani::any::<u8>() & 1;
        assert_eq!(ct::ct_eq(&a, &b), if a == b { 1 } else { 0 });
        let mut out = [0u8; 8];
        ct::ct_select_bytes(c, &a, &b, &mut out);
        assert_eq!(out, if c == 1 { a } else { b });
    }

    #[kani::proof]
    fn kani_secret_types_sound() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let x: i32 = kani::any();
        let sa = secret::SecretU32::new(a);
        let sb = secret::SecretU32::new(b);
        assert_eq!(sa.ct_eq(sb).declassify_bool(), a == b);
        assert_eq!(sa.ct_lt(sb).declassify_bool(), a < b);
        assert_eq!(secret::SecretI32::new(x).ct_abs().declassify(), x.unsigned_abs());
    }

    #[kani::proof]
    fn kani_mlkem_compress_divfree_all_inputs() {
        let x: u16 = kani::any();
        kani::assume(x < 3329);
        for d in [1u32, 5, 11] {
            let got = mlkem1024::compress_d(x, d);
            let exact = ((((x as u64) << d) + 1664) / 3329) & ((1u64 << d) - 1);
            assert_eq!(got as u64, exact);
        }
    }

    #[kani::proof]
    fn kani_mlkem_barrett_and_csubq_exact() {
        let a: i16 = kani::any();
        let r = mlkem1024::csubq_to_u16(a);
        assert!(r < 3329);
        let diff = (r as i32) - (a as i32);
        assert_eq!(diff.rem_euclid(3329), 0);
    }

    #[kani::proof]
    fn kani_mldsa_freeze_and_center_q_exact() {
        let a: i32 = kani::any();
        kani::assume(a >= -(1 << 28) && a <= (1 << 28));
        let f = mldsa87::freeze(a);
        assert!(f >= 0 && f < mldsa87::Q);
        assert_eq!((f as i64 - a as i64).rem_euclid(mldsa87::Q as i64), 0);
        let c = mldsa87::center_q(a);
        assert!(c >= -(mldsa87::Q - 1) / 2 && c <= (mldsa87::Q - 1) / 2);
        assert_eq!((c as i64 - a as i64).rem_euclid(mldsa87::Q as i64), 0);
    }

    #[kani::proof]
    fn kani_mldsa_decompose_all_field_elements() {
        let r: i32 = kani::any();
        kani::assume(r >= 0 && r < mldsa87::Q);
        let (r1, r0) = mldsa87::decompose(r);
        assert!(r1 >= 0 && r1 <= 15);
        assert!(r0 >= -mldsa87::GAMMA2 && r0 <= mldsa87::GAMMA2);
        let recon = (r1 as i64 * 2 * mldsa87::GAMMA2 as i64 + r0 as i64).rem_euclid(mldsa87::Q as i64);
        assert_eq!(recon, r as i64);
    }

    #[kani::proof]
    fn kani_mldsa_power2round_all_field_elements() {
        let r: i32 = kani::any();
        kani::assume(r >= 0 && r < mldsa87::Q);
        let (r1, r0) = mldsa87::power2round(r);
        assert!(r0 > -(1 << 12) && r0 <= (1 << 12));
        assert_eq!((r1 << 13) + r0, r);
    }

    #[cfg(feature = "ffi")]
    #[kani::proof]
    fn kani_ffi_range_and_overlap_sound() {
        let a_ptr: usize = kani::any();
        let a_len: usize = kani::any();
        let b_ptr: usize = kani::any();
        let b_len: usize = kani::any();
        if a_len > 0 && a_ptr == 0 {
            assert!(!ffi::check_range(a_ptr as *const u8, a_len));
        }
        if a_len > 0 && a_ptr.checked_add(a_len).is_none() {
            assert!(!ffi::check_range(a_ptr as *const u8, a_len));
        }
        assert_eq!(
            ffi::ranges_overlap(a_ptr as *const u8, a_len, b_ptr as *const u8, b_len),
            ffi::ranges_overlap(b_ptr as *const u8, b_len, a_ptr as *const u8, a_len)
        );
        if a_len > 0 && b_len > 0 {
            if let (Some(a1), Some(b1)) = (a_ptr.checked_add(a_len), b_ptr.checked_add(b_len)) {
                let p: usize = kani::any();
                if p >= a_ptr && p < a1 && p >= b_ptr && p < b1 {
                    assert!(ffi::ranges_overlap(a_ptr as *const u8, a_len, b_ptr as *const u8, b_len));
                }
            }
        }
    }

    #[kani::proof]
    fn kani_x25519_limb_sub_no_underflow() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        kani::assume(a < (1u64 << 52) && b < (1u64 << 52));
        const P4_0: u64 = 4 * ((1u64 << 51) - 19);
        const P4_I: u64 = 4 * ((1u64 << 51) - 1);
        let r0 = (a + P4_0) - b;
        let ri = (a + P4_I) - b;
        assert!(r0 < (1u64 << 54));
        assert!(ri < (1u64 << 54));
    }
}

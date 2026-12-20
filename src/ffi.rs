//! Hardened C-ABI / Freestanding WASM Boundary (`feature = "ffi"`).

use super::*;
use core::ptr::NonNull;

/// Error code returned when any FFI pointer is null, overflows, exceeds WASM arena
/// bounds, or aliases an output buffer.
pub const ERR_INVALID_PTR: i32 = -100;
pub const ERR_INVALID_SLOT: i32 = -101;

// Static Linear-Memory Arena (Zero Heap Allocator in WASM; 384 KB supports Suite 3 Triple-Hybrid + streaming)
pub const ARENA_SIZE: usize = 384 * 1024;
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
    let ok = mlkem1024::decapsulate(ct, dk, ss);
    ct::ct_stack_burn();
    if ok { 0 } else { -1 }
}

// -----------------------------------------------------------------------
// ISO/IEC 18033-2 FrodoKEM-1344-SHAKE Exports (Unstructured Plain LWE)
// -----------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn wasm_frodokem1344_keygen_internal(
    rand112_ptr: *const u8,
    pk_ptr: *mut u8,
    sk_ptr: *mut u8,
) -> i32 {
    let ins = [(rand112_ptr, frodokem1344::KEYGEN_RAND_BYTES)];
    if !out_disjoint(pk_ptr, frodokem1344::PK_BYTES, &ins)
        || !out_disjoint(sk_ptr, frodokem1344::SK_BYTES, &ins)
        || ranges_overlap(
            pk_ptr as *const u8,
            frodokem1344::PK_BYTES,
            sk_ptr as *const u8,
            frodokem1344::SK_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (r, pk, sk) = unsafe {
        match (
            as_array::<{ frodokem1344::KEYGEN_RAND_BYTES }>(rand112_ptr),
            as_array_mut::<{ frodokem1344::PK_BYTES }>(pk_ptr),
            as_array_mut::<{ frodokem1344::SK_BYTES }>(sk_ptr),
        ) {
            (Some(r), Some(p), Some(s)) => (r, p, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    frodokem1344::keygen_internal(r, pk, sk);
    0
}

#[no_mangle]
pub extern "C" fn wasm_frodokem1344_encaps_internal(
    pk_ptr: *const u8,
    rand96_ptr: *const u8,
    ct_ptr: *mut u8,
    ss_ptr: *mut u8,
) -> i32 {
    let ins = [
        (pk_ptr, frodokem1344::PK_BYTES),
        (rand96_ptr, frodokem1344::ENCAPS_RAND_BYTES),
    ];
    if !out_disjoint(ct_ptr, frodokem1344::CT_BYTES, &ins)
        || !out_disjoint(ss_ptr, frodokem1344::SS_BYTES, &ins)
        || ranges_overlap(
            ct_ptr as *const u8,
            frodokem1344::CT_BYTES,
            ss_ptr as *const u8,
            frodokem1344::SS_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (pk, r, ct, ss) = unsafe {
        match (
            as_array::<{ frodokem1344::PK_BYTES }>(pk_ptr),
            as_array::<{ frodokem1344::ENCAPS_RAND_BYTES }>(rand96_ptr),
            as_array_mut::<{ frodokem1344::CT_BYTES }>(ct_ptr),
            as_array_mut::<{ frodokem1344::SS_BYTES }>(ss_ptr),
        ) {
            (Some(p), Some(r), Some(c), Some(s)) => (p, r, c, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    frodokem1344::encaps_internal(pk, r, ct, ss);
    0
}

#[no_mangle]
pub extern "C" fn wasm_frodokem1344_decaps(
    ct_ptr: *const u8,
    sk_ptr: *const u8,
    ss_ptr: *mut u8,
) -> i32 {
    if !out_disjoint(
        ss_ptr,
        frodokem1344::SS_BYTES,
        &[(ct_ptr, frodokem1344::CT_BYTES), (sk_ptr, frodokem1344::SK_BYTES)],
    ) {
        return ERR_INVALID_PTR;
    }
    let (ct, sk, ss) = unsafe {
        match (
            as_array::<{ frodokem1344::CT_BYTES }>(ct_ptr),
            as_array::<{ frodokem1344::SK_BYTES }>(sk_ptr),
            as_array_mut::<{ frodokem1344::SS_BYTES }>(ss_ptr),
        ) {
            (Some(c), Some(k), Some(s)) => (c, k, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    frodokem1344::decapsulate(ct, sk, ss);
    0
}

// -----------------------------------------------------------------------
// NIST Round 4 HQC-5 (v5.1.0 Code-Based KEM) Exports
// -----------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn wasm_hqc256_keygen_internal(
    seed32_ptr: *const u8,
    pk_ptr: *mut u8,
    sk_ptr: *mut u8,
) -> i32 {
    let ins = [(seed32_ptr, hqc256::KEYGEN_RAND_BYTES)];
    if !out_disjoint(pk_ptr, hqc256::PK_BYTES, &ins)
        || !out_disjoint(sk_ptr, hqc256::SK_BYTES, &ins)
        || ranges_overlap(
            pk_ptr as *const u8,
            hqc256::PK_BYTES,
            sk_ptr as *const u8,
            hqc256::SK_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (seed, pk, sk) = unsafe {
        match (
            as_array::<{ hqc256::KEYGEN_RAND_BYTES }>(seed32_ptr),
            as_array_mut::<{ hqc256::PK_BYTES }>(pk_ptr),
            as_array_mut::<{ hqc256::SK_BYTES }>(sk_ptr),
        ) {
            (Some(r), Some(p), Some(s)) => (r, p, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    hqc256::keygen_internal(seed, pk, sk);
    0
}

#[no_mangle]
pub extern "C" fn wasm_hqc256_encaps_internal(
    pk_ptr: *const u8,
    rand48_ptr: *const u8,
    ct_ptr: *mut u8,
    ss_ptr: *mut u8,
) -> i32 {
    let ins = [
        (pk_ptr, hqc256::PK_BYTES),
        (rand48_ptr, hqc256::ENCAPS_RAND_BYTES),
    ];
    if !out_disjoint(ct_ptr, hqc256::CT_BYTES, &ins)
        || !out_disjoint(ss_ptr, hqc256::SS_BYTES, &ins)
        || ranges_overlap(
            ct_ptr as *const u8,
            hqc256::CT_BYTES,
            ss_ptr as *const u8,
            hqc256::SS_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (pk, r, ct, ss) = unsafe {
        match (
            as_array::<{ hqc256::PK_BYTES }>(pk_ptr),
            as_array::<{ hqc256::ENCAPS_RAND_BYTES }>(rand48_ptr),
            as_array_mut::<{ hqc256::CT_BYTES }>(ct_ptr),
            as_array_mut::<{ hqc256::SS_BYTES }>(ss_ptr),
        ) {
            (Some(p), Some(r), Some(c), Some(s)) => (p, r, c, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    hqc256::encaps_internal(pk, r, ct, ss);
    0
}

#[no_mangle]
pub extern "C" fn wasm_hqc256_decaps(
    ct_ptr: *const u8,
    sk_ptr: *const u8,
    ss_ptr: *mut u8,
) -> i32 {
    if !out_disjoint(
        ss_ptr,
        hqc256::SS_BYTES,
        &[(ct_ptr, hqc256::CT_BYTES), (sk_ptr, hqc256::SK_BYTES)],
    ) {
        return ERR_INVALID_PTR;
    }
    let (ct, sk, ss) = unsafe {
        match (
            as_array::<{ hqc256::CT_BYTES }>(ct_ptr),
            as_array::<{ hqc256::SK_BYTES }>(sk_ptr),
            as_array_mut::<{ hqc256::SS_BYTES }>(ss_ptr),
        ) {
            (Some(c), Some(k), Some(s)) => (c, k, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    hqc256::decapsulate(ct, sk, ss);
    ct::ct_stack_burn();
    0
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
    let ok = unsafe {
        let drbg = &mut *core::ptr::addr_of_mut!(GLOBAL_DRBG);
        drbg.reseed(entropy, pers)
    };
    if ok { 0 } else { -1 }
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
    let ok = unsafe { (*state_ptr).reseed(entropy, pers) };
    if ok { 0 } else { -1 }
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
pub extern "C" fn wasm_triple_keygen_internal(
    seed208_ptr: *const u8,
    pk_ptr: *mut u8,
    sk_ptr: *mut u8,
) -> i32 {
    let ins = [(seed208_ptr, envelope::TRIPLE_SEED_BYTES)];
    if !out_disjoint(pk_ptr, envelope::TRIPLE_PK_BYTES, &ins)
        || !out_disjoint(sk_ptr, envelope::TRIPLE_SK_BYTES, &ins)
        || ranges_overlap(
            pk_ptr as *const u8,
            envelope::TRIPLE_PK_BYTES,
            sk_ptr as *const u8,
            envelope::TRIPLE_SK_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (seed, pk, sk) = unsafe {
        match (
            as_array::<{ envelope::TRIPLE_SEED_BYTES }>(seed208_ptr),
            as_array_mut::<{ envelope::TRIPLE_PK_BYTES }>(pk_ptr),
            as_array_mut::<{ envelope::TRIPLE_SK_BYTES }>(sk_ptr),
        ) {
            (Some(s), Some(p), Some(k)) => (s, p, k),
            _ => return ERR_INVALID_PTR,
        }
    };
    envelope::triple_keygen_internal(seed, pk, sk);
    0
}

#[no_mangle]
pub extern "C" fn wasm_quad_keygen_internal(
    seed240_ptr: *const u8,
    pk_ptr: *mut u8,
    sk_ptr: *mut u8,
) -> i32 {
    let ins = [(seed240_ptr, envelope::QUAD_SEED_BYTES)];
    if !out_disjoint(pk_ptr, envelope::QUAD_PK_BYTES, &ins)
        || !out_disjoint(sk_ptr, envelope::QUAD_SK_BYTES, &ins)
        || ranges_overlap(
            pk_ptr as *const u8,
            envelope::QUAD_PK_BYTES,
            sk_ptr as *const u8,
            envelope::QUAD_SK_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (seed, pk, sk) = unsafe {
        match (
            as_array::<{ envelope::QUAD_SEED_BYTES }>(seed240_ptr),
            as_array_mut::<{ envelope::QUAD_PK_BYTES }>(pk_ptr),
            as_array_mut::<{ envelope::QUAD_SK_BYTES }>(sk_ptr),
        ) {
            (Some(s), Some(p), Some(k)) => (s, p, k),
            _ => return ERR_INVALID_PTR,
        }
    };
    envelope::quad_keygen_internal(seed, pk, sk);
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
    let rc = envelope::vault_open(expected_suite, sk, env, aad, out);
    ct::ct_stack_burn();
    rc
}

// -----------------------------------------------------------------------
// APQW v2 Single-Shot Full CMT-4 Vault Exports (256-bit PQ Payload MAC)
// -----------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn wasm_vault_seal_v2(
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
    envelope::vault_seal_v2(suite, pk, pt, aad, rand64, out)
}

#[no_mangle]
pub extern "C" fn wasm_vault_open_v2(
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
    let rc = envelope::vault_open_v2(expected_suite, sk, env, aad, out);
    ct::ct_stack_burn();
    rc
}

// -----------------------------------------------------------------------
// Stripping-Resistant Composite Hybrid Signatures (ML-DSA-87 + SLH-DSA-256s)
// -----------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn wasm_hybrid_sig_keygen_internal(
    seed128_ptr: *const u8,
    pk_ptr: *mut u8,
    sk_ptr: *mut u8,
) -> i32 {
    let ins = [(seed128_ptr, hybrid_sig::SEED_BYTES)];
    if !out_disjoint(pk_ptr, hybrid_sig::PK_BYTES, &ins)
        || !out_disjoint(sk_ptr, hybrid_sig::SK_BYTES, &ins)
        || ranges_overlap(
            pk_ptr as *const u8,
            hybrid_sig::PK_BYTES,
            sk_ptr as *const u8,
            hybrid_sig::SK_BYTES,
        )
    {
        return ERR_INVALID_PTR;
    }
    let (seed, pk, sk) = unsafe {
        match (
            as_array::<{ hybrid_sig::SEED_BYTES }>(seed128_ptr),
            as_array_mut::<{ hybrid_sig::PK_BYTES }>(pk_ptr),
            as_array_mut::<{ hybrid_sig::SK_BYTES }>(sk_ptr),
        ) {
            (Some(s), Some(p), Some(k)) => (s, p, k),
            _ => return ERR_INVALID_PTR,
        }
    };
    hybrid_sig::keygen_internal(seed, pk, sk);
    0
}

#[no_mangle]
pub extern "C" fn wasm_hybrid_sig_sign(
    pk_ptr: *const u8,
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rand64_ptr: *const u8,
    deterministic: i32,
    sig_ptr: *mut u8,
) -> i32 {
    let ins = [
        (pk_ptr, hybrid_sig::PK_BYTES),
        (sk_ptr, hybrid_sig::SK_BYTES),
        (msg_ptr, msg_len),
        (ctx_ptr, ctx_len),
        (rand64_ptr, hybrid_sig::SIGN_RAND_BYTES),
    ];
    if !out_disjoint(sig_ptr, hybrid_sig::SIG_BYTES, &ins) {
        return ERR_INVALID_PTR;
    }
    let (pk, sk, msg, ctx, rand64, sig) = unsafe {
        match (
            as_array::<{ hybrid_sig::PK_BYTES }>(pk_ptr),
            as_array::<{ hybrid_sig::SK_BYTES }>(sk_ptr),
            as_slice(msg_ptr, msg_len),
            as_slice(ctx_ptr, ctx_len),
            as_array::<{ hybrid_sig::SIGN_RAND_BYTES }>(rand64_ptr),
            as_array_mut::<{ hybrid_sig::SIG_BYTES }>(sig_ptr),
        ) {
            (Some(p), Some(k), Some(m), Some(c), Some(r), Some(s)) => (p, k, m, c, r, s),
            _ => return ERR_INVALID_PTR,
        }
    };
    if hybrid_sig::sign(pk, sk, msg, ctx, rand64, deterministic != 0, sig) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn wasm_hybrid_sig_verify(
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
            as_array::<{ hybrid_sig::PK_BYTES }>(pk_ptr),
            as_slice(msg_ptr, msg_len),
            as_slice(ctx_ptr, ctx_len),
            as_slice(sig_ptr, sig_len),
        ) {
            (Some(p), Some(m), Some(c), Some(s)) => (p, m, c, s),
            _ => return 0,
        }
    };
    if hybrid_sig::verify(pk, msg, ctx, sig) { 1 } else { 0 }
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

/// Byte size required for a caller-owned thread-safe `StreamCipher` state.
#[no_mangle]
pub extern "C" fn pqc_stream_state_size() -> usize {
    core::mem::size_of::<envelope::StreamCipher>()
}

#[inline]
fn valid_stream_ctx(state_ptr: *mut envelope::StreamCipher) -> bool {
    let align = core::mem::align_of::<envelope::StreamCipher>();
    !state_ptr.is_null() && ((state_ptr as usize) & (align - 1)) == 0
}

/// Initialize a caller-owned `StreamCipher` for sealing (thread-safe on native).
#[no_mangle]
pub extern "C" fn pqc_stream_seal_init_ctx(
    state_ptr: *mut envelope::StreamCipher,
    suite: u8,
    pk_ptr: *const u8,
    pk_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    rand64_ptr: *const u8,
    hdr_out_ptr: *mut u8,
    hdr_out_cap: usize,
) -> i32 {
    if !valid_stream_ctx(state_ptr) {
        return ERR_INVALID_PTR;
    }
    let st_bytes = core::mem::size_of::<envelope::StreamCipher>();
    let ins = [(pk_ptr, pk_len), (aad_ptr, aad_len), (rand64_ptr, 64)];
    if !out_disjoint(state_ptr as *mut u8, st_bytes, &ins)
        || !out_disjoint(hdr_out_ptr, hdr_out_cap, &ins)
        || ranges_overlap(state_ptr as *const u8, st_bytes, hdr_out_ptr as *const u8, hdr_out_cap)
    {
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
    unsafe { (*state_ptr).init_seal(suite, pk, aad, rand64, hdr_out) }
}

/// Seal one chunk using a caller-owned `StreamCipher` (thread-safe on native).
#[no_mangle]
pub extern "C" fn pqc_stream_seal_chunk_ctx(
    state_ptr: *mut envelope::StreamCipher,
    pt_ptr: *const u8,
    pt_len: usize,
    is_final: i32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if !valid_stream_ctx(state_ptr) {
        return ERR_INVALID_PTR;
    }
    let st_bytes = core::mem::size_of::<envelope::StreamCipher>();
    if !out_disjoint(out_ptr, out_cap, &[(pt_ptr, pt_len), (state_ptr as *const u8, st_bytes)])
        || ranges_overlap(state_ptr as *const u8, st_bytes, pt_ptr, pt_len)
    {
        return ERR_INVALID_PTR;
    }
    let (pt, out) = unsafe {
        match (as_slice(pt_ptr, pt_len), as_slice_mut(out_ptr, out_cap)) {
            (Some(p), Some(o)) => (p, o),
            _ => return ERR_INVALID_PTR,
        }
    };
    unsafe { (*state_ptr).seal_chunk(pt, is_final != 0, out) }
}

/// Initialize a caller-owned `StreamCipher` for opening (thread-safe on native).
#[no_mangle]
pub extern "C" fn pqc_stream_open_init_ctx(
    state_ptr: *mut envelope::StreamCipher,
    expected_suite: u8,
    sk_ptr: *const u8,
    sk_len: usize,
    hdr_ptr: *const u8,
    hdr_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
) -> i32 {
    if !valid_stream_ctx(state_ptr) {
        return ERR_INVALID_PTR;
    }
    let st_bytes = core::mem::size_of::<envelope::StreamCipher>();
    if !out_disjoint(state_ptr as *mut u8, st_bytes, &[(sk_ptr, sk_len), (hdr_ptr, hdr_len), (aad_ptr, aad_len)]) {
        return ERR_INVALID_PTR;
    }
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
    unsafe { (*state_ptr).init_open(expected_suite, sk, hdr, aad) }
}

/// Open one chunk using a caller-owned `StreamCipher` (thread-safe on native).
#[no_mangle]
pub extern "C" fn pqc_stream_open_chunk_ctx(
    state_ptr: *mut envelope::StreamCipher,
    ct_ptr: *const u8,
    ct_len: usize,
    is_final: i32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if !valid_stream_ctx(state_ptr) {
        return ERR_INVALID_PTR;
    }
    let st_bytes = core::mem::size_of::<envelope::StreamCipher>();
    if !out_disjoint(out_ptr, out_cap, &[(ct_ptr, ct_len), (state_ptr as *const u8, st_bytes)])
        || ranges_overlap(state_ptr as *const u8, st_bytes, ct_ptr, ct_len)
    {
        return ERR_INVALID_PTR;
    }
    let (ct_buf, out) = unsafe {
        match (as_slice(ct_ptr, ct_len), as_slice_mut(out_ptr, out_cap)) {
            (Some(c), Some(o)) => (c, o),
            _ => return ERR_INVALID_PTR,
        }
    };
    unsafe { (*state_ptr).open_chunk(ct_buf, is_final != 0, out) }
}

/// Volatile-zeroize a caller-owned `StreamCipher`.
#[no_mangle]
pub extern "C" fn pqc_stream_zeroize_ctx(state_ptr: *mut envelope::StreamCipher) -> i32 {
    if !valid_stream_ctx(state_ptr) {
        return ERR_INVALID_PTR;
    }
    unsafe { (*state_ptr).zeroize() };
    0
}

// -----------------------------------------------------------------------
// Opaque In-WASM Secret Key Slots (Secret Keys Never Touch JS GC Heap)
// -----------------------------------------------------------------------

pub const MAX_KEY_SLOTS: usize = 8;
const SLOT_EMPTY: u8 = 0;
const SLOT_MLKEM1024_DK: u8 = 1;
const SLOT_HYBRID_SK: u8 = 2;
const SLOT_MLDSA87_SK: u8 = 3;
const SLOT_TRIPLE_SK: u8 = 4;
const SLOT_FRODO_SK: u8 = 5;
const SLOT_QUAD_SK: u8 = 6;
const SLOT_HQC_SK: u8 = 7;

/// Largest secret key any slot can hold (Suite 5 quad-hybrid).
const SLOT_CAPACITY: usize = envelope::QUAD_SK_BYTES;

struct KeySlot {
    kind: u8,
    len: usize,
    data: [u8; SLOT_CAPACITY],
}

impl KeySlot {
    const fn empty() -> Self {
        Self {
            kind: SLOT_EMPTY,
            len: 0,
            data: [0u8; SLOT_CAPACITY],
        }
    }
    fn wipe(&mut self) {
        if self.len > 0 {
            let n = if self.len <= SLOT_CAPACITY { self.len } else { SLOT_CAPACITY };
            ct::ct_zeroize(&mut self.data[0..n]);
        }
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

/// Generate a keypair for any vault suite (1..=4) whose secret key stays inside WASM slot
/// `slot_id`. `seed_len` must be 96 (suites 1 and 2), 208 (suite 3) or 112 (suite 4).
/// Only the public key is copied into `pk_out_ptr`.
#[no_mangle]
pub extern "C" fn wasm_slot_keygen_vault_v2(
    slot_id: usize,
    suite: u8,
    seed_ptr: *const u8,
    seed_len: usize,
    pk_out_ptr: *mut u8,
    pk_out_cap: usize,
) -> i32 {
    if slot_id >= MAX_KEY_SLOTS {
        return ERR_INVALID_SLOT;
    }
    if suite == envelope::SUITE_PURE_MLKEM1024 || suite == envelope::SUITE_HYBRID_X25519_MLKEM1024 {
        if seed_len != 96 {
            return -1;
        }
        return wasm_slot_keygen_vault(slot_id, suite, seed_ptr, pk_out_ptr, pk_out_cap);
    }
    if !out_disjoint(pk_out_ptr, pk_out_cap, &[(seed_ptr, seed_len)]) {
        return ERR_INVALID_PTR;
    }
    let (seed, pk_out) = unsafe {
        match (as_slice(seed_ptr, seed_len), as_slice_mut(pk_out_ptr, pk_out_cap)) {
            (Some(s), Some(p)) => (s, p),
            _ => return ERR_INVALID_PTR,
        }
    };
    let slot = unsafe { &mut (*core::ptr::addr_of_mut!(KEY_SLOTS))[slot_id] };
    slot.wipe();
    if suite == envelope::SUITE_TRIPLE_HYBRID {
        let seed_arr: &[u8; envelope::TRIPLE_SEED_BYTES] = match seed.try_into() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if pk_out.len() < envelope::TRIPLE_PK_BYTES {
            return -2;
        }
        let pk_arr: &mut [u8; envelope::TRIPLE_PK_BYTES] =
            match (&mut pk_out[0..envelope::TRIPLE_PK_BYTES]).try_into() {
                Ok(p) => p,
                Err(_) => return -2,
            };
        let sk_arr: &mut [u8; envelope::TRIPLE_SK_BYTES] =
            match (&mut slot.data[0..envelope::TRIPLE_SK_BYTES]).try_into() {
                Ok(s) => s,
                Err(_) => return -2,
            };
        envelope::triple_keygen_internal(seed_arr, pk_arr, sk_arr);
        slot.kind = SLOT_TRIPLE_SK;
        slot.len = envelope::TRIPLE_SK_BYTES;
        envelope::TRIPLE_PK_BYTES as i32
    } else if suite == envelope::SUITE_PURE_FRODOKEM1344 {
        let seed_arr: &[u8; frodokem1344::KEYGEN_RAND_BYTES] = match seed.try_into() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if pk_out.len() < frodokem1344::PK_BYTES {
            return -2;
        }
        let pk_arr: &mut [u8; frodokem1344::PK_BYTES] =
            match (&mut pk_out[0..frodokem1344::PK_BYTES]).try_into() {
                Ok(p) => p,
                Err(_) => return -2,
            };
        let sk_arr: &mut [u8; frodokem1344::SK_BYTES] =
            match (&mut slot.data[0..frodokem1344::SK_BYTES]).try_into() {
                Ok(s) => s,
                Err(_) => return -2,
            };
        frodokem1344::keygen_internal(seed_arr, pk_arr, sk_arr);
        slot.kind = SLOT_FRODO_SK;
        slot.len = frodokem1344::SK_BYTES;
        frodokem1344::PK_BYTES as i32
    } else if suite == envelope::SUITE_QUAD_HYBRID {
        let seed_arr: &[u8; envelope::QUAD_SEED_BYTES] = match seed.try_into() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if pk_out.len() < envelope::QUAD_PK_BYTES {
            return -2;
        }
        let pk_arr: &mut [u8; envelope::QUAD_PK_BYTES] =
            match (&mut pk_out[0..envelope::QUAD_PK_BYTES]).try_into() {
                Ok(p) => p,
                Err(_) => return -2,
            };
        envelope::quad_keygen_internal(seed_arr, pk_arr, &mut slot.data);
        slot.kind = SLOT_QUAD_SK;
        slot.len = envelope::QUAD_SK_BYTES;
        envelope::QUAD_PK_BYTES as i32
    } else if suite == envelope::SUITE_PURE_HQC256 {
        let seed_arr: &[u8; hqc256::KEYGEN_RAND_BYTES] = match seed.try_into() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if pk_out.len() < hqc256::PK_BYTES {
            return -2;
        }
        let pk_arr: &mut [u8; hqc256::PK_BYTES] =
            match (&mut pk_out[0..hqc256::PK_BYTES]).try_into() {
                Ok(p) => p,
                Err(_) => return -2,
            };
        let sk_arr: &mut [u8; hqc256::SK_BYTES] =
            match (&mut slot.data[0..hqc256::SK_BYTES]).try_into() {
                Ok(s) => s,
                Err(_) => return -2,
            };
        hqc256::keygen_internal(seed_arr, pk_arr, sk_arr);
        slot.kind = SLOT_HQC_SK;
        slot.len = hqc256::SK_BYTES;
        hqc256::PK_BYTES as i32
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
    ct::copy_bytes(&mut slot.data[0..mldsa87::SK_BYTES], &sk);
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
        envelope::SUITE_TRIPLE_HYBRID => SLOT_TRIPLE_SK,
        envelope::SUITE_PURE_FRODOKEM1344 => SLOT_FRODO_SK,
        envelope::SUITE_QUAD_HYBRID => SLOT_QUAD_SK,
        envelope::SUITE_PURE_HQC256 => SLOT_HQC_SK,
        _ => return -3,
    };
    if slot.kind != expected_kind {
        ct::ct_zeroize(out);
        return ERR_INVALID_SLOT;
    }
    let rc = envelope::vault_open(expected_suite, &slot.data[0..slot.len], env, aad, out);
    ct::ct_stack_burn();
    rc
}

/// Open an APQW v2 (full CMT-4) vault using the secret key sealed inside `slot_id`.
#[no_mangle]
pub extern "C" fn wasm_slot_vault_open_v2(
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
        envelope::SUITE_TRIPLE_HYBRID => SLOT_TRIPLE_SK,
        envelope::SUITE_PURE_FRODOKEM1344 => SLOT_FRODO_SK,
        envelope::SUITE_QUAD_HYBRID => SLOT_QUAD_SK,
        envelope::SUITE_PURE_HQC256 => SLOT_HQC_SK,
        _ => return -3,
    };
    if slot.kind != expected_kind {
        ct::ct_zeroize(out);
        return ERR_INVALID_SLOT;
    }
    let rc = envelope::vault_open_v2(expected_suite, &slot.data[0..slot.len], env, aad, out);
    ct::ct_stack_burn();
    rc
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
    let sk: &[u8; mldsa87::SK_BYTES] = match slot.data[0..mldsa87::SK_BYTES].try_into() {
        Ok(s) => s,
        Err(_) => return ERR_INVALID_SLOT,
    };
    if mldsa87::sign_pure(sk, msg, ctx, rnd, sig) { 0 } else { -1 }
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

#[cfg(test)]
pub(crate) fn test_populate_vault_slot_raw(slot_id: usize, suite: u8) {
    assert!(slot_id < MAX_KEY_SLOTS);
    let (kind, len) = match suite {
        envelope::SUITE_TRIPLE_HYBRID => (SLOT_TRIPLE_SK, envelope::TRIPLE_SK_BYTES),
        envelope::SUITE_PURE_FRODOKEM1344 => (SLOT_FRODO_SK, frodokem1344::SK_BYTES),
        envelope::SUITE_QUAD_HYBRID => (SLOT_QUAD_SK, envelope::QUAD_SK_BYTES),
        envelope::SUITE_PURE_HQC256 => (SLOT_HQC_SK, hqc256::SK_BYTES),
        _ => panic!("unsupported suite for raw slot population"),
    };
    unsafe {
        let slot = &mut (*core::ptr::addr_of_mut!(KEY_SLOTS))[slot_id];
        slot.wipe();
        slot.kind = kind;
        slot.len = len;
        // Touch first and last bytes of the 43-46 KB backing buffer so Miri checks full provenance.
        slot.data[0] = 0x5A;
        slot.data[len - 1] = 0xA5;
    }
}

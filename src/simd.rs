//! Zero-Dependency `#![no_std]` Hardware SIMD Acceleration Profile (`feature = "simd"`).
//!
//! - `x86_64` runtime CPUID dispatch (no `std` required):
//!   - AES-NI + PCLMULQDQ: 4-block-pipelined AES-256-GCM + constant-time Guéron GHASH
//!   - PCLMULQDQ: constant-time GF(2)[X] carryless schoolbook base case for HQC-5 Karatsuba
//!   - AVX2: 16-lane `i16` ML-KEM-1024 NTT / Barrett / poly ops, and
//!           8-lane `i32` ML-DSA-87 Montgomery pointwise / NTT / freeze ops
//! - `wasm32` (`+simd128`): 8-lane `i16x8` ML-KEM, 4-lane `i32x4` ML-DSA, and
//!   constant-time register-only `i8x16.swizzle` nibble-split GF(2)[X] CLMUL for HQC-5
//! - `aarch64`: baseline NEON (`vqtbl1q_u8` CLMUL, `i16x8` ML-KEM Barrett reduce) and
//!   ARMv8 Crypto Extensions (`vmull_p64` PMULL for HQC-5 when `target_feature = "aes"`)
//!
//! Every SIMD kernel is differentially tested bit-for-bit against the pure scalar
//! reference implementation. Build with `--no-default-features` to force scalar-only.

#[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
pub mod x86 {
    use crate::ct::{copy_bytes, ct_eq, ct_zeroize, ct_zeroize_u64};
    use core::arch::x86_64::*;
    use core::sync::atomic::{AtomicU8, Ordering};

    static CACHE_AESNI: AtomicU8 = AtomicU8::new(0);
    static CACHE_AVX2: AtomicU8 = AtomicU8::new(0);

    /// `#![no_std]` cached CPUID check for SSE2 + SSSE3 + SSE4.1 + AES-NI + PCLMULQDQ.
    #[inline(always)]
    pub fn has_aesni_pclmul() -> bool {
        let c = CACHE_AESNI.load(Ordering::Relaxed);
        if c != 0 {
            return c == 2;
        }
        let leaf1 = __cpuid(1);
        let req = (1u32 << 1) | (1u32 << 9) | (1u32 << 19) | (1u32 << 25);
        let ok = (leaf1.ecx & req) == req;
        CACHE_AESNI.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
        ok
    }

    /// `#![no_std]` cached CPUID + XGETBV check for OS-enabled AVX2.
    #[inline(always)]
    pub fn has_avx2() -> bool {
        let c = CACHE_AVX2.load(Ordering::Relaxed);
        if c != 0 {
            return c == 2;
        }
        let leaf1 = __cpuid(1);
        let osxsave = (leaf1.ecx & (1u32 << 27)) != 0;
        let avx = (leaf1.ecx & (1u32 << 28)) != 0;
        let ok = if !osxsave || !avx {
            false
        } else {
            let xcr0 = unsafe { _xgetbv(0) };
            if (xcr0 & 0x6) != 0x6 {
                false
            } else {
                let leaf7 = __cpuid_count(7, 0);
                (leaf7.ebx & (1u32 << 5)) != 0
            }
        };
        CACHE_AVX2.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
        ok
    }

    // -----------------------------------------------------------------------
    // AES-NI + PCLMULQDQ AES-256-GCM
    // -----------------------------------------------------------------------

    #[inline]
    #[target_feature(enable = "aes,sse2")]
    unsafe fn aes256_expand_even(mut t1: __m128i, t2: __m128i) -> __m128i {
        let mut t2 = _mm_shuffle_epi32(t2, 0xFF);
        let mut t3 = _mm_slli_si128(t1, 4);
        t1 = _mm_xor_si128(t1, t3);
        t3 = _mm_slli_si128(t3, 4);
        t1 = _mm_xor_si128(t1, t3);
        t3 = _mm_slli_si128(t3, 4);
        t1 = _mm_xor_si128(t1, t3);
        t2 = _mm_xor_si128(t1, t2);
        t2
    }

    #[inline]
    #[target_feature(enable = "aes,sse2")]
    unsafe fn aes256_expand_odd(t1: __m128i, mut t3: __m128i) -> __m128i {
        let t4 = _mm_aeskeygenassist_si128(t1, 0x00);
        let t2 = _mm_shuffle_epi32(t4, 0xAA);
        let mut t4 = _mm_slli_si128(t3, 4);
        t3 = _mm_xor_si128(t3, t4);
        t4 = _mm_slli_si128(t4, 4);
        t3 = _mm_xor_si128(t3, t4);
        t4 = _mm_slli_si128(t4, 4);
        t3 = _mm_xor_si128(t3, t4);
        _mm_xor_si128(t3, t2)
    }

    #[target_feature(enable = "aes,sse2")]
    unsafe fn aes256_key_schedule(key: &[u8; 32]) -> [__m128i; 15] {
        let mut rk = [_mm_setzero_si128(); 15];
        let mut t1 = _mm_loadu_si128(key.as_ptr() as *const __m128i);
        let mut t3 = _mm_loadu_si128(key.as_ptr().add(16) as *const __m128i);
        rk[0] = t1;
        rk[1] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x01));
        rk[2] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[3] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x02));
        rk[4] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[5] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x04));
        rk[6] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[7] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x08));
        rk[8] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[9] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x10));
        rk[10] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[11] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x20));
        rk[12] = t1;
        t3 = aes256_expand_odd(t1, t3);
        rk[13] = t3;

        t1 = aes256_expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x40));
        rk[14] = t1;
        rk
    }

    #[inline]
    #[target_feature(enable = "aes,sse2")]
    unsafe fn aes256_enc_block(mut b: __m128i, rk: &[__m128i; 15]) -> __m128i {
        b = _mm_xor_si128(b, rk[0]);
        let mut r = 1;
        while r < 14 {
            b = _mm_aesenc_si128(b, rk[r]);
            r += 1;
        }
        _mm_aesenclast_si128(b, rk[14])
    }

    #[inline]
    #[target_feature(enable = "aes,sse2")]
    unsafe fn aes256_enc_4blocks(
        mut b0: __m128i,
        mut b1: __m128i,
        mut b2: __m128i,
        mut b3: __m128i,
        rk: &[__m128i; 15],
    ) -> (__m128i, __m128i, __m128i, __m128i) {
        let k0 = rk[0];
        b0 = _mm_xor_si128(b0, k0);
        b1 = _mm_xor_si128(b1, k0);
        b2 = _mm_xor_si128(b2, k0);
        b3 = _mm_xor_si128(b3, k0);
        let mut r = 1;
        while r < 14 {
            let kr = rk[r];
            b0 = _mm_aesenc_si128(b0, kr);
            b1 = _mm_aesenc_si128(b1, kr);
            b2 = _mm_aesenc_si128(b2, kr);
            b3 = _mm_aesenc_si128(b3, kr);
            r += 1;
        }
        let k14 = rk[14];
        (
            _mm_aesenclast_si128(b0, k14),
            _mm_aesenclast_si128(b1, k14),
            _mm_aesenclast_si128(b2, k14),
            _mm_aesenclast_si128(b3, k14),
        )
    }

    /// Constant-time Guéron PCLMULQDQ GF(2^128) multiplication (a, b already byte-reversed).
    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,ssse3,sse4.1")]
    unsafe fn ghash_mul_clmul(a: __m128i, b: __m128i) -> __m128i {
        let tmp3 = _mm_clmulepi64_si128(a, b, 0x00); // a0 * b0
        let tmp6 = _mm_clmulepi64_si128(a, b, 0x11); // a1 * b1
        let a_xor = _mm_xor_si128(a, _mm_srli_si128(a, 8));
        let b_xor = _mm_xor_si128(b, _mm_srli_si128(b, 8));
        let tmp4 = _mm_xor_si128(
            _mm_xor_si128(_mm_clmulepi64_si128(a_xor, b_xor, 0x00), tmp3),
            tmp6,
        );

        let mut lo = _mm_xor_si128(tmp3, _mm_slli_si128(tmp4, 8));
        let mut hi = _mm_xor_si128(tmp6, _mm_srli_si128(tmp4, 8));

        // Shift 256-bit [hi, lo] left by 1 bit
        let lo_msb = _mm_srli_epi64(_mm_srli_si128(lo, 8), 63);
        let lo_mid = _mm_slli_si128(_mm_srli_epi64(lo, 63), 8);
        let hi_mid = _mm_slli_si128(_mm_srli_epi64(hi, 63), 8);
        lo = _mm_or_si128(_mm_slli_epi64(lo, 1), lo_mid);
        hi = _mm_or_si128(_mm_or_si128(_mm_slli_epi64(hi, 1), hi_mid), lo_msb);

        // Guéron reduction modulo reflected P(x) = x^128 + x^127 + x^126 + x^121 + 1
        let t1 = _mm_slli_epi64(lo, 63);
        let t2 = _mm_slli_epi64(lo, 62);
        let t3 = _mm_slli_epi64(lo, 57);
        let lo_new = _mm_xor_si128(lo, _mm_slli_si128(_mm_xor_si128(_mm_xor_si128(t1, t2), t3), 8));

        // Fold lo_new into hi: hi ^ lo_new ^ (lo_new >> 1) ^ (lo_new >> 2) ^ (lo_new >> 7)
        let r1 = _mm_or_si128(_mm_srli_epi64(lo_new, 1), _mm_srli_si128(_mm_slli_epi64(lo_new, 63), 8));
        let r2 = _mm_or_si128(_mm_srli_epi64(lo_new, 2), _mm_srli_si128(_mm_slli_epi64(lo_new, 62), 8));
        let r7 = _mm_or_si128(_mm_srli_epi64(lo_new, 7), _mm_srli_si128(_mm_slli_epi64(lo_new, 57), 8));
        _mm_xor_si128(
            _mm_xor_si128(hi, lo_new),
            _mm_xor_si128(_mm_xor_si128(r1, r2), r7),
        )
    }

    #[target_feature(enable = "pclmulqdq,sse2,ssse3,sse4.1")]
    unsafe fn ghash_compute_clmul(h_rev: __m128i, aad: &[u8], ct: &[u8]) -> __m128i {
        let bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        let mut y = _mm_setzero_si128();

        let mut feed = |data: &[u8]| {
            let mut pos = 0;
            while pos + 16 <= data.len() {
                let blk = _mm_shuffle_epi8(
                    _mm_loadu_si128(data.as_ptr().add(pos) as *const __m128i),
                    bswap,
                );
                y = ghash_mul_clmul(_mm_xor_si128(y, blk), h_rev);
                pos += 16;
            }
            if pos < data.len() {
                let mut pad = [0u8; 16];
                copy_bytes(&mut pad, &data[pos..]);
                let blk = _mm_shuffle_epi8(_mm_loadu_si128(pad.as_ptr() as *const __m128i), bswap);
                y = ghash_mul_clmul(_mm_xor_si128(y, blk), h_rev);
            }
        };

        feed(aad);
        feed(ct);

        let aad_bits = (aad.len() as u64) << 3;
        let ct_bits = (ct.len() as u64) << 3;
        let len_blk = _mm_set_epi64x(aad_bits as i64, ct_bits as i64);
        y = ghash_mul_clmul(_mm_xor_si128(y, len_blk), h_rev);
        _mm_shuffle_epi8(y, bswap)
    }

    #[inline]
    #[target_feature(enable = "aes,sse2,ssse3")]
    unsafe fn gctr_aesni(rk: &[__m128i; 15], iv: &[u8; 12], src: &[u8], dst: &mut [u8]) {
        let mut j0_bytes = [0u8; 16];
        copy_bytes(&mut j0_bytes[..12], iv);
        let mut ctr_val: u32 = 1;
        let mut pos = 0;

        while pos + 64 <= src.len() {
            let c1 = ctr_val.wrapping_add(1);
            let c2 = ctr_val.wrapping_add(2);
            let c3 = ctr_val.wrapping_add(3);
            let c4 = ctr_val.wrapping_add(4);
            ctr_val = c4;

            let mut b = j0_bytes;
            copy_bytes(&mut b[12..16], &c1.to_be_bytes());
            let m0 = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            copy_bytes(&mut b[12..16], &c2.to_be_bytes());
            let m1 = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            copy_bytes(&mut b[12..16], &c3.to_be_bytes());
            let m2 = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            copy_bytes(&mut b[12..16], &c4.to_be_bytes());
            let m3 = _mm_loadu_si128(b.as_ptr() as *const __m128i);

            let (k0, k1, k2, k3) = aes256_enc_4blocks(m0, m1, m2, m3, rk);
            let s0 = _mm_loadu_si128(src.as_ptr().add(pos) as *const __m128i);
            let s1 = _mm_loadu_si128(src.as_ptr().add(pos + 16) as *const __m128i);
            let s2 = _mm_loadu_si128(src.as_ptr().add(pos + 32) as *const __m128i);
            let s3 = _mm_loadu_si128(src.as_ptr().add(pos + 48) as *const __m128i);

            _mm_storeu_si128(dst.as_mut_ptr().add(pos) as *mut __m128i, _mm_xor_si128(s0, k0));
            _mm_storeu_si128(dst.as_mut_ptr().add(pos + 16) as *mut __m128i, _mm_xor_si128(s1, k1));
            _mm_storeu_si128(dst.as_mut_ptr().add(pos + 32) as *mut __m128i, _mm_xor_si128(s2, k2));
            _mm_storeu_si128(dst.as_mut_ptr().add(pos + 48) as *mut __m128i, _mm_xor_si128(s3, k3));
            pos += 64;
        }

        let mut ks = [0u8; 16];
        while pos < src.len() {
            ctr_val = ctr_val.wrapping_add(1);
            copy_bytes(&mut j0_bytes[12..16], &ctr_val.to_be_bytes());
            let m = _mm_loadu_si128(j0_bytes.as_ptr() as *const __m128i);
            let k = aes256_enc_block(m, rk);
            _mm_storeu_si128(ks.as_mut_ptr() as *mut __m128i, k);
            let take = if src.len() - pos > 16 { 16 } else { src.len() - pos };
            let mut i = 0;
            while i < take {
                dst[pos + i] = src[pos + i] ^ ks[i];
                i += 1;
            }
            pos += take;
        }
        ct_zeroize(&mut ks);
    }

    #[target_feature(enable = "aes,pclmulqdq,sse2,ssse3,sse4.1")]
    pub unsafe fn aes256_gcm_encrypt_aesni(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
        tag: &mut [u8; 16],
    ) -> bool {
        if pt.len() != ct.len() || !crate::aes_gcm::check_gcm_lengths(aad.len(), pt.len()) {
            return false;
        }
        let mut rk = aes256_key_schedule(key);
        let bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        let h_raw = aes256_enc_block(_mm_setzero_si128(), &rk);
        let h_rev = _mm_shuffle_epi8(h_raw, bswap);

        let mut j0_bytes = [0u8; 16];
        copy_bytes(&mut j0_bytes[..12], iv);
        j0_bytes[15] = 1;
        let e_j0 = aes256_enc_block(_mm_loadu_si128(j0_bytes.as_ptr() as *const __m128i), &rk);

        gctr_aesni(&rk, iv, pt, ct);
        let s = ghash_compute_clmul(h_rev, aad, ct);
        let t = _mm_xor_si128(s, e_j0);
        _mm_storeu_si128(tag.as_mut_ptr() as *mut __m128i, t);

        // Volatile-zeroize round keys
        let rk_u64 = core::slice::from_raw_parts_mut(rk.as_mut_ptr() as *mut u64, 30);
        ct_zeroize_u64(rk_u64);
        true
    }

    #[target_feature(enable = "aes,pclmulqdq,sse2,ssse3,sse4.1")]
    pub unsafe fn aes256_gcm_decrypt_aesni(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
        pt: &mut [u8],
    ) -> bool {
        if ct.len() != pt.len() || !crate::aes_gcm::check_gcm_lengths(aad.len(), ct.len()) {
            ct_zeroize(pt);
            return false;
        }
        let mut rk = aes256_key_schedule(key);
        let bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        let h_raw = aes256_enc_block(_mm_setzero_si128(), &rk);
        let h_rev = _mm_shuffle_epi8(h_raw, bswap);

        let mut j0_bytes = [0u8; 16];
        copy_bytes(&mut j0_bytes[..12], iv);
        j0_bytes[15] = 1;
        let e_j0 = aes256_enc_block(_mm_loadu_si128(j0_bytes.as_ptr() as *const __m128i), &rk);

        // Encrypt-then-MAC: authenticate BEFORE decrypting
        let s = ghash_compute_clmul(h_rev, aad, ct);
        let mut expected = [0u8; 16];
        _mm_storeu_si128(expected.as_mut_ptr() as *mut __m128i, _mm_xor_si128(s, e_j0));
        let ok = crate::ct::declassify_u8(ct_eq(&expected, tag));
        ct_zeroize(&mut expected);

        if ok != 1 {
            ct_zeroize(pt);
            let rk_u64 = core::slice::from_raw_parts_mut(rk.as_mut_ptr() as *mut u64, 30);
            ct_zeroize_u64(rk_u64);
            return false;
        }

        gctr_aesni(&rk, iv, ct, pt);
        let rk_u64 = core::slice::from_raw_parts_mut(rk.as_mut_ptr() as *mut u64, 30);
        ct_zeroize_u64(rk_u64);
        true
    }

    // -----------------------------------------------------------------------
    // AVX2 ML-KEM-1024 (16-lane i16 NTT butterflies, Barrett reduce, poly ops)
    // -----------------------------------------------------------------------

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn fqmul_x16(a: __m256i, b: __m256i) -> __m256i {
        let q = _mm256_set1_epi16(3329);
        let qinv = _mm256_set1_epi16(-3327i16); // Q * -3327 == 1 mod 2^16
        let lo = _mm256_mullo_epi16(a, b);
        let hi = _mm256_mulhi_epi16(a, b);
        let t = _mm256_mullo_epi16(lo, qinv);
        let tq_hi = _mm256_mulhi_epi16(t, q);
        _mm256_sub_epi16(hi, tq_hi)
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mlkem_poly_reduce_avx2(a: &mut [i16; 256]) {
        let q = _mm256_set1_epi16(3329);
        let v = _mm256_set1_epi16(20159);
        let mut i = 0;
        while i < 256 {
            let x = _mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i);
            let t = _mm256_mulhi_epi16(x, v);
            let t = _mm256_srai_epi16(_mm256_add_epi16(t, _mm256_set1_epi16(512)), 10);
            let r = _mm256_sub_epi16(x, _mm256_mullo_epi16(t, q));
            _mm256_storeu_si256(a.as_mut_ptr().add(i) as *mut __m256i, r);
            i += 16;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mlkem_poly_add_avx2(r: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        let mut i = 0;
        while i < 256 {
            let va = _mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr().add(i) as *const __m256i);
            _mm256_storeu_si256(r.as_mut_ptr().add(i) as *mut __m256i, _mm256_add_epi16(va, vb));
            i += 16;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mlkem_poly_sub_avx2(r: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        let mut i = 0;
        while i < 256 {
            let va = _mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr().add(i) as *const __m256i);
            _mm256_storeu_si256(r.as_mut_ptr().add(i) as *mut __m256i, _mm256_sub_epi16(va, vb));
            i += 16;
        }
    }

    /// AVX2 forward NTT upper layers (`len = 128, 64, 32, 16`) bit-exact with scalar `fqmul`.
    /// Returns updated zeta index `k` so caller finishes `len = 8, 4, 2`.
    #[target_feature(enable = "avx2")]
    pub unsafe fn mlkem_ntt_upper_avx2(a: &mut [i16; 256], zetas: &[i16; 128]) -> usize {
        let mut k: usize = 1;
        let mut len: usize = 128;
        while len >= 16 {
            let mut start = 0;
            while start < 256 {
                let z = _mm256_set1_epi16(zetas[k]);
                k += 1;
                let mut j = start;
                while j < start + len {
                    let lo = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                    let hi = _mm256_loadu_si256(a.as_ptr().add(j + len) as *const __m256i);
                    let t = fqmul_x16(z, hi);
                    _mm256_storeu_si256(a.as_mut_ptr().add(j + len) as *mut __m256i, _mm256_sub_epi16(lo, t));
                    _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, _mm256_add_epi16(lo, t));
                    j += 16;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        k
    }

    /// AVX2 inverse NTT upper layers (`len = 16, 32, 64, 128`) + final scale `inv_n_mont`.
    #[target_feature(enable = "avx2")]
    pub unsafe fn mlkem_inv_ntt_upper_avx2(
        a: &mut [i16; 256],
        zetas: &[i16; 128],
        mut k: usize,
        inv_n_mont: i16,
    ) {
        let q = _mm256_set1_epi16(3329);
        let v = _mm256_set1_epi16(20159);
        let mut len: usize = 16;
        while len <= 128 {
            let mut start = 0;
            while start < 256 {
                let z = _mm256_set1_epi16(zetas[k]);
                k = k.wrapping_sub(1);
                let mut j = start;
                while j < start + len {
                    let lo = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                    let hi = _mm256_loadu_si256(a.as_ptr().add(j + len) as *const __m256i);
                    let sum = _mm256_add_epi16(lo, hi);
                    // Barrett reduce sum identically to scalar barrett_reduce
                    let bt = _mm256_mulhi_epi16(sum, v);
                    let bt = _mm256_srai_epi16(_mm256_add_epi16(bt, _mm256_set1_epi16(512)), 10);
                    let sum_r = _mm256_sub_epi16(sum, _mm256_mullo_epi16(bt, q));
                    let diff = _mm256_sub_epi16(hi, lo);
                    let prod = fqmul_x16(z, diff);
                    _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, sum_r);
                    _mm256_storeu_si256(a.as_mut_ptr().add(j + len) as *mut __m256i, prod);
                    j += 16;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let f = _mm256_set1_epi16(inv_n_mont);
        let mut j = 0;
        while j < 256 {
            let x = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
            _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, fqmul_x16(x, f));
            j += 16;
        }
    }

    // -----------------------------------------------------------------------
    // AVX2 ML-DSA-87 (8-lane i32 Montgomery pointwise & upper NTT layers)
    // -----------------------------------------------------------------------

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn mldsa_mont_mul_x8(a: __m256i, b: __m256i) -> __m256i {
        let q = _mm256_set1_epi32(8_380_417);
        let qinv = _mm256_set1_epi32(58_728_449);

        // Even lanes (0, 2, 4, 6)
        let prod_e = _mm256_mul_epi32(a, b);
        let t_e = _mm256_mul_epi32(prod_e, qinv);
        let tq_e = _mm256_mul_epi32(t_e, q);
        let r_e = _mm256_srli_epi64(_mm256_sub_epi64(prod_e, tq_e), 32);

        // Odd lanes (1, 3, 5, 7) shifted into even positions
        let a_o = _mm256_srli_epi64(a, 32);
        let b_o = _mm256_srli_epi64(b, 32);
        let prod_o = _mm256_mul_epi32(a_o, b_o);
        let t_o = _mm256_mul_epi32(prod_o, qinv);
        let tq_o = _mm256_mul_epi32(t_o, q);
        let r_o = _mm256_sub_epi64(prod_o, tq_o); // high 32 bits already in odd positions!

        _mm256_blend_epi32(r_e, r_o, 0xAA)
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mldsa_poly_pointwise_mont_avx2(
        c: &mut [i32; 256],
        a: &[i32; 256],
        b: &[i32; 256],
    ) {
        let mut i = 0;
        while i < 256 {
            let va = _mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr().add(i) as *const __m256i);
            _mm256_storeu_si256(c.as_mut_ptr().add(i) as *mut __m256i, mldsa_mont_mul_x8(va, vb));
            i += 8;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mldsa_poly_pointwise_acc_mont_avx2(
        c: &mut [i32; 256],
        a: &[i32; 256],
        b: &[i32; 256],
    ) {
        let mut i = 0;
        while i < 256 {
            let vc = _mm256_loadu_si256(c.as_ptr().add(i) as *const __m256i);
            let va = _mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr().add(i) as *const __m256i);
            let prod = mldsa_mont_mul_x8(va, vb);
            _mm256_storeu_si256(c.as_mut_ptr().add(i) as *mut __m256i, _mm256_add_epi32(vc, prod));
            i += 8;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn mldsa_ntt_upper_avx2(a: &mut [i32; 256], zetas: &[i32; 256]) -> usize {
        let mut k: usize = 0;
        let mut len: usize = 128;
        while len >= 8 {
            let mut start = 0;
            while start < 256 {
                k += 1;
                let z = _mm256_set1_epi32(zetas[k]);
                let mut j = start;
                while j < start + len {
                    let lo = _mm256_loadu_si256(a.as_ptr().add(j) as *const __m256i);
                    let hi = _mm256_loadu_si256(a.as_ptr().add(j + len) as *const __m256i);
                    let t = mldsa_mont_mul_x8(z, hi);
                    _mm256_storeu_si256(a.as_mut_ptr().add(j + len) as *mut __m256i, _mm256_sub_epi32(lo, t));
                    _mm256_storeu_si256(a.as_mut_ptr().add(j) as *mut __m256i, _mm256_add_epi32(lo, t));
                    j += 8;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        k
    }

    // -----------------------------------------------------------------------
    // PCLMULQDQ Carryless GF(2)[X] Base-Case Multiplication for HQC-5
    // -----------------------------------------------------------------------

    #[target_feature(enable = "pclmulqdq,sse2")]
    unsafe fn hqc_schoolbook_mul_pclmul(r: &mut [u64], a: &[u64], b: &[u64]) {
        let n = a.len();
        let mut i = 0;
        while i < 2 * n {
            r[i] = 0;
            i += 1;
        }
        let mut i = 0;
        while i < n {
            let va = _mm_set_epi64x(0, a[i] as i64);
            let mut j = 0;
            while j < n {
                let vb = _mm_set_epi64x(0, b[j] as i64);
                let prod = _mm_clmulepi64_si128(va, vb, 0x00);
                let lo = _mm_cvtsi128_si64(prod) as u64;
                let hi = _mm_cvtsi128_si64(_mm_srli_si128(prod, 8)) as u64;
                r[i + j] ^= lo;
                r[i + j + 1] ^= hi;
                j += 1;
            }
            i += 1;
        }
    }

    /// Safe runtime-dispatched PCLMULQDQ carryless schoolbook multiply for HQC-5.
    /// Returns `true` if hardware PCLMULQDQ was used, `false` to fall back to scalar.
    #[inline]
    pub fn hqc_schoolbook_mul_if_supported(r: &mut [u64], a: &[u64], b: &[u64]) -> bool {
        if a.len() != b.len() || r.len() < 2 * a.len() || !has_aesni_pclmul() {
            return false;
        }
        unsafe { hqc_schoolbook_mul_pclmul(r, a, b) };
        true
    }
}

// ---------------------------------------------------------------------------
// WASM SIMD128 Acceleration Profile (`-C target-feature=+simd128`)
// ---------------------------------------------------------------------------

#[cfg(all(feature = "simd", target_arch = "wasm32", target_feature = "simd128"))]
pub mod wasm_simd {
    use core::arch::wasm32::*;

    #[inline]
    pub fn mlkem_poly_add_simd128(r: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        let mut i = 0;
        while i < 256 {
            unsafe {
                let va = v128_load(a.as_ptr().add(i) as *const v128);
                let vb = v128_load(b.as_ptr().add(i) as *const v128);
                v128_store(r.as_mut_ptr().add(i) as *mut v128, i16x8_add(va, vb));
            }
            i += 8;
        }
    }

    #[inline]
    pub fn mlkem_poly_sub_simd128(r: &mut [i16; 256], a: &[i16; 256], b: &[i16; 256]) {
        let mut i = 0;
        while i < 256 {
            unsafe {
                let va = v128_load(a.as_ptr().add(i) as *const v128);
                let vb = v128_load(b.as_ptr().add(i) as *const v128);
                v128_store(r.as_mut_ptr().add(i) as *mut v128, i16x8_sub(va, vb));
            }
            i += 8;
        }
    }

    #[inline]
    pub fn mlkem_poly_reduce_simd128(a: &mut [i16; 256]) {
        let q = i16x8_splat(3329);
        let v = i32x4_splat(20159);
        let rnd = i32x4_splat(1 << 25);
        let mut i = 0;
        while i < 256 {
            unsafe {
                let x = v128_load(a.as_ptr().add(i) as *const v128);
                let lo = i32x4_extend_low_i16x8(x);
                let hi = i32x4_extend_high_i16x8(x);
                let t_lo = i32x4_shr(i32x4_add(i32x4_mul(lo, v), rnd), 26);
                let t_hi = i32x4_shr(i32x4_add(i32x4_mul(hi, v), rnd), 26);
                let t = i16x8_narrow_i32x4(t_lo, t_hi);
                let r = i16x8_sub(x, i16x8_mul(t, q));
                v128_store(a.as_mut_ptr().add(i) as *mut v128, r);
            }
            i += 8;
        }
    }

    /// Constant-time register-only 4-bit GF(2) multiplication table for a secret nibble `x` (0..15).
    /// Entry `k` (0..15) equals `clmul4(x, k) <= 0x7F` (degree <= 6). Zero memory indexing.
    #[inline(always)]
    fn build_clmul4_lut(x: u8) -> v128 {
        let m0 = u8x16(
            0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
            0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
        );
        let m1 = u8x16(
            0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF,
            0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF,
        );
        let m2 = u8x16(
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        );
        let m3 = u8x16(
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        );
        let v0 = v128_and(u8x16_splat(x), m0);
        let v1 = v128_and(u8x16_splat(x << 1), m1);
        let v2 = v128_and(u8x16_splat(x << 2), m2);
        let v3 = v128_and(u8x16_splat(x << 3), m3);
        v128_xor(v128_xor(v0, v1), v128_xor(v2, v3))
    }

    /// Constant-time WASM SIMD128 `i8x16.swizzle` nibble-split GF(2)[X] schoolbook
    /// carryless multiplication for HQC-5 Karatsuba leaves (`n <= 16` u64 words).
    /// Zero secret-dependent branches, zero secret memory indices, zero div/float opcodes.
    #[inline]
    pub fn hqc_schoolbook_mul_simd128(r: &mut [u64], a: &[u64], b: &[u64]) -> bool {
        let n = a.len();
        if n == 0 || n != b.len() || n > 16 || r.len() < 2 * n {
            return false;
        }
        let n_bytes = n * 8;
        let chunks = (n_bytes + 15) >> 4;
        let mut b_bytes = [0u8; 128];
        let mut i = 0;
        while i < n {
            let le = b[i].to_le_bytes();
            let o = i * 8;
            b_bytes[o] = le[0];
            b_bytes[o + 1] = le[1];
            b_bytes[o + 2] = le[2];
            b_bytes[o + 3] = le[3];
            b_bytes[o + 4] = le[4];
            b_bytes[o + 5] = le[5];
            b_bytes[o + 6] = le[6];
            b_bytes[o + 7] = le[7];
            i += 1;
        }

        let mask_0f = u8x16_splat(0x0F);
        let mut b_lo = [u8x16_splat(0); 8];
        let mut b_hi = [u8x16_splat(0); 8];
        let mut c = 0;
        while c < chunks {
            let vb = unsafe { v128_load(b_bytes.as_ptr().add(c * 16) as *const v128) };
            b_lo[c] = v128_and(vb, mask_0f);
            b_hi[c] = v128_and(u16x8_shr(vb, 4), mask_0f);
            c += 1;
        }

        let mut acc0 = [0u8; 272];
        let mut acc4 = [0u8; 272];

        let mut wi = 0;
        while wi < n {
            let aw = a[wi];
            let mut bi = 0;
            while bi < 8 {
                let m = wi * 8 + bi;
                let ab = ((aw >> (bi * 8)) & 0xFF) as u8;
                let lut_lo = build_clmul4_lut(ab & 0x0F);
                let lut_hi = build_clmul4_lut(ab >> 4);

                let mut c = 0;
                while c < chunks {
                    let off = m + c * 16;
                    let bl = b_lo[c];
                    let bh = b_hi[c];
                    let p0 = i8x16_swizzle(lut_lo, bl);
                    let p1 = v128_xor(i8x16_swizzle(lut_lo, bh), i8x16_swizzle(lut_hi, bl));
                    let p2 = i8x16_swizzle(lut_hi, bh);
                    unsafe {
                        let p_a0 = acc0.as_mut_ptr().add(off) as *mut v128;
                        v128_store(p_a0, v128_xor(v128_load(p_a0 as *const v128), p0));
                        let p_a0_1 = acc0.as_mut_ptr().add(off + 1) as *mut v128;
                        v128_store(p_a0_1, v128_xor(v128_load(p_a0_1 as *const v128), p2));
                        let p_a4 = acc4.as_mut_ptr().add(off) as *mut v128;
                        v128_store(p_a4, v128_xor(v128_load(p_a4 as *const v128), p1));
                    }
                    c += 1;
                }
                bi += 1;
            }
            wi += 1;
        }

        let mut prev_hi: u8 = 0;
        let mut w = 0;
        while w < 2 * n {
            let o = w * 8;
            let mut bytes = [0u8; 8];
            let mut k = 0;
            while k < 8 {
                let a4 = acc4[o + k];
                bytes[k] = acc0[o + k] ^ (a4 << 4) ^ prev_hi;
                prev_hi = a4 >> 4;
                k += 1;
            }
            r[w] = u64::from_le_bytes(bytes);
            w += 1;
        }

        crate::ct::ct_zeroize(&mut b_bytes);
        crate::ct::ct_zeroize(&mut acc0);
        crate::ct::ct_zeroize(&mut acc4);
        true
    }
}

// ---------------------------------------------------------------------------
// AArch64 NEON + ARMv8 Crypto (PMULL) Acceleration Profile
// ---------------------------------------------------------------------------

#[cfg(all(feature = "simd", target_arch = "aarch64", not(miri), not(kani)))]
pub mod aarch64 {
    use core::arch::aarch64::*;

    /// Baseline AArch64 NEON 8-lane `i16` Barrett reduction for ML-KEM-1024 (`q = 3329`).
    #[inline]
    pub fn mlkem_poly_reduce_neon(a: &mut [i16; 256]) {
        unsafe {
            let vq = vdupq_n_s16(3329);
            let vv = vdupq_n_s32(20159);
            let vrnd = vdupq_n_s32(1 << 25);
            let mut i = 0;
            while i < 256 {
                let x = vld1q_s16(a.as_ptr().add(i));
                let lo = vmovl_s16(vget_low_s16(x));
                let hi = vmovl_s16(vget_high_s16(x));
                let t_lo = vshrq_n_s32(vaddq_s32(vmulq_s32(lo, vv), vrnd), 26);
                let t_hi = vshrq_n_s32(vaddq_s32(vmulq_s32(hi, vv), vrnd), 26);
                let t = vcombine_s16(vmovn_s32(t_lo), vmovn_s32(t_hi));
                let res = vmlsq_s16(x, t, vq);
                vst1q_s16(a.as_mut_ptr().add(i), res);
                i += 8;
            }
        }
    }

    /// Hardware ARMv8 `PMULL` (`vmull_p64`) carryless schoolbook multiply for HQC-5
    /// when compiled with ARMv8 Crypto (`+aes`).
    #[cfg(target_feature = "aes")]
    #[inline]
    pub fn hqc_schoolbook_mul_if_supported(r: &mut [u64], a: &[u64], b: &[u64]) -> bool {
        let n = a.len();
        if n == 0 || n != b.len() || r.len() < 2 * n {
            return false;
        }
        let mut i = 0;
        while i < 2 * n {
            r[i] = 0;
            i += 1;
        }
        unsafe {
            let mut i = 0;
            while i < n {
                let ai = a[i];
                let mut j = 0;
                while j < n {
                    let prod: u128 = vmull_p64(ai, b[j]);
                    r[i + j] ^= prod as u64;
                    r[i + j + 1] ^= (prod >> 64) as u64;
                    j += 1;
                }
                i += 1;
            }
        }
        true
    }

    /// Baseline AArch64 NEON `vqtbl1q_u8` register-only constant-time nibble-split
    /// GF(2)[X] carryless schoolbook multiply for HQC-5 (works on EVERY AArch64 CPU).
    #[cfg(not(target_feature = "aes"))]
    #[inline]
    pub fn hqc_schoolbook_mul_if_supported(r: &mut [u64], a: &[u64], b: &[u64]) -> bool {
        let n = a.len();
        if n == 0 || n != b.len() || n > 16 || r.len() < 2 * n {
            return false;
        }
        let n_bytes = n * 8;
        let chunks = (n_bytes + 15) >> 4;
        let mut b_bytes = [0u8; 128];
        let mut i = 0;
        while i < n {
            let le = b[i].to_le_bytes();
            let o = i * 8;
            b_bytes[o] = le[0];
            b_bytes[o + 1] = le[1];
            b_bytes[o + 2] = le[2];
            b_bytes[o + 3] = le[3];
            b_bytes[o + 4] = le[4];
            b_bytes[o + 5] = le[5];
            b_bytes[o + 6] = le[6];
            b_bytes[o + 7] = le[7];
            i += 1;
        }

        const M0: [u8; 16] = [
            0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
            0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
        ];
        const M1: [u8; 16] = [
            0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF,
            0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF,
        ];
        const M2: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        const M3: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];

        let mut acc0 = [0u8; 272];
        let mut acc4 = [0u8; 272];

        unsafe {
            let m0 = vld1q_u8(M0.as_ptr());
            let m1 = vld1q_u8(M1.as_ptr());
            let m2 = vld1q_u8(M2.as_ptr());
            let m3 = vld1q_u8(M3.as_ptr());
            let mask_0f = vdupq_n_u8(0x0F);

            let mut b_lo = [vdupq_n_u8(0); 8];
            let mut b_hi = [vdupq_n_u8(0); 8];
            let mut c = 0;
            while c < chunks {
                let vb = vld1q_u8(b_bytes.as_ptr().add(c * 16));
                b_lo[c] = vandq_u8(vb, mask_0f);
                b_hi[c] = vshrq_n_u8(vb, 4);
                c += 1;
            }

            let mut wi = 0;
            while wi < n {
                let aw = a[wi];
                let mut bi = 0;
                while bi < 8 {
                    let m = wi * 8 + bi;
                    let ab = ((aw >> (bi * 8)) & 0xFF) as u8;
                    let lo = ab & 0x0F;
                    let hi = ab >> 4;
                    let lut_lo = veorq_u8(
                        veorq_u8(vandq_u8(vdupq_n_u8(lo), m0), vandq_u8(vdupq_n_u8(lo << 1), m1)),
                        veorq_u8(vandq_u8(vdupq_n_u8(lo << 2), m2), vandq_u8(vdupq_n_u8(lo << 3), m3)),
                    );
                    let lut_hi = veorq_u8(
                        veorq_u8(vandq_u8(vdupq_n_u8(hi), m0), vandq_u8(vdupq_n_u8(hi << 1), m1)),
                        veorq_u8(vandq_u8(vdupq_n_u8(hi << 2), m2), vandq_u8(vdupq_n_u8(hi << 3), m3)),
                    );

                    let mut c = 0;
                    while c < chunks {
                        let off = m + c * 16;
                        let bl = b_lo[c];
                        let bh = b_hi[c];
                        let p0 = vqtbl1q_u8(lut_lo, bl);
                        let p1 = veorq_u8(vqtbl1q_u8(lut_lo, bh), vqtbl1q_u8(lut_hi, bl));
                        let p2 = vqtbl1q_u8(lut_hi, bh);
                        let p_a0 = acc0.as_mut_ptr().add(off);
                        vst1q_u8(p_a0, veorq_u8(vld1q_u8(p_a0), p0));
                        let p_a0_1 = acc0.as_mut_ptr().add(off + 1);
                        vst1q_u8(p_a0_1, veorq_u8(vld1q_u8(p_a0_1), p2));
                        let p_a4 = acc4.as_mut_ptr().add(off);
                        vst1q_u8(p_a4, veorq_u8(vld1q_u8(p_a4), p1));
                        c += 1;
                    }
                    bi += 1;
                }
                wi += 1;
            }
        }

        let mut prev_hi: u8 = 0;
        let mut w = 0;
        while w < 2 * n {
            let o = w * 8;
            let mut bytes = [0u8; 8];
            let mut k = 0;
            while k < 8 {
                let a4 = acc4[o + k];
                bytes[k] = acc0[o + k] ^ (a4 << 4) ^ prev_hi;
                prev_hi = a4 >> 4;
                k += 1;
            }
            r[w] = u64::from_le_bytes(bytes);
            w += 1;
        }

        crate::ct::ct_zeroize(&mut b_bytes);
        crate::ct::ct_zeroize(&mut acc0);
        crate::ct::ct_zeroize(&mut acc4);
        true
    }
}

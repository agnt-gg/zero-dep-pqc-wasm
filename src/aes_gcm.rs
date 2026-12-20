//! 100% From-Scratch Bitsliced Constant-Time AES-256-GCM (NIST FIPS 197 + SP 800-38D).
//!
//! - ZERO S-box lookup tables: uses the Boyar-Peralta Boolean circuit over 8 u16 bit-planes
//!   (immune to cache-timing attacks). Verified over all 256 inputs in `rigidity.rs`.
//! - ZERO GHASH lookup tables: pure branchless bit-level carryless multiplication in GF(2^128).
//! - Constant-time tag comparison and mandatory plaintext zeroization on authentication failure.

use crate::ct::{copy_bytes, ct_barrier_u64, ct_barrier_u8, ct_eq, ct_zeroize, ct_zeroize_u32};
use crate::secret::SecretBuf;

/// NIST SP 800-38D §5.2.1.1 maximum plaintext/ciphertext length: 2^39 - 256 bits = 2^36 - 32 bytes.
pub const MAX_PT_BYTES: u64 = (1u64 << 36) - 32;
/// NIST SP 800-38D §5.2.1.1 maximum AAD length: 2^64 - 1 bits = 2^61 - 1 bytes.
pub const MAX_AAD_BYTES: u64 = (1u64 << 61) - 1;

/// Validate SP 800-38D message and AAD length bounds (prevents 32-bit GCTR counter wrap on 64-bit targets).
#[inline(always)]
pub fn check_gcm_lengths(aad_len: usize, msg_len: usize) -> bool {
    (msg_len as u64) <= MAX_PT_BYTES && (aad_len as u64) <= MAX_AAD_BYTES
}

/// Boyar-Peralta (2010) bitsliced AES S-box operating on 16 bytes in parallel.
/// Bit-plane `p[0]` = LSB (bit 0) ... `p[7]` = MSB (bit 7).
#[inline]
pub fn bitslice_sbox(p: &mut [u32; 8]) {
    // Map to Boyar-Peralta convention: x0 = MSB (bit 7) .. x7 = LSB (bit 0)
    let x0 = p[7];
    let x1 = p[6];
    let x2 = p[5];
    let x3 = p[4];
    let x4 = p[3];
    let x5 = p[2];
    let x6 = p[1];
    let x7 = p[0];

    // Top linear transformation
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Middle non-linear transformation (GF(2^4) tower inversion)
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;

    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transformation (with XNOR for affine constant 0x63)
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;

    let s0 = t59 ^ t63;
    let s6 = (t56 ^ t62) ^ 0xFFFF;
    let s7 = (t48 ^ t60) ^ 0xFFFF;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = (t64 ^ s3) ^ 0xFFFF;
    let s2 = (t55 ^ t67) ^ 0xFFFF;

    // Map back: s0 = MSB (bit 7) .. s7 = LSB (bit 0)
    p[7] = s0;
    p[6] = s1;
    p[5] = s2;
    p[4] = s3;
    p[3] = s4;
    p[2] = s5;
    p[1] = s6;
    p[0] = s7;
}

/// Apply bitsliced S-box to all 16 bytes of an AES state block in constant time.
#[inline(never)]
pub fn sub_bytes_block(state: &mut [u8; 16]) {
    let mut p0: u32 = 0;
    let mut p1: u32 = 0;
    let mut p2: u32 = 0;
    let mut p3: u32 = 0;
    let mut p4: u32 = 0;
    let mut p5: u32 = 0;
    let mut p6: u32 = 0;
    let mut p7: u32 = 0;
    let mut i = 0u32;
    while i < 16 {
        let b = state[i as usize] as u32;
        p0 |= (b & 1) << i;
        p1 |= ((b >> 1) & 1) << i;
        p2 |= ((b >> 2) & 1) << i;
        p3 |= ((b >> 3) & 1) << i;
        p4 |= ((b >> 4) & 1) << i;
        p5 |= ((b >> 5) & 1) << i;
        p6 |= ((b >> 6) & 1) << i;
        p7 |= ((b >> 7) & 1) << i;
        i += 1;
    }

    let mut planes = [p0, p1, p2, p3, p4, p5, p6, p7];
    bitslice_sbox(&mut planes);

    let mut j = 0u32;
    while j < 16 {
        let mut v: u8 = 0;
        v |= ((planes[0] >> j) & 1) as u8;
        v |= (((planes[1] >> j) & 1) as u8) << 1;
        v |= (((planes[2] >> j) & 1) as u8) << 2;
        v |= (((planes[3] >> j) & 1) as u8) << 3;
        v |= (((planes[4] >> j) & 1) as u8) << 4;
        v |= (((planes[5] >> j) & 1) as u8) << 5;
        v |= (((planes[6] >> j) & 1) as u8) << 6;
        v |= (((planes[7] >> j) & 1) as u8) << 7;
        state[j as usize] = v;
        j += 1;
    }
}

/// Apply bitsliced S-box to a single 32-bit word (for AES-256 key schedule).
#[inline]
fn sub_word(w: u32) -> u32 {
    let mut blk = [0u8; 16];
    let bytes = w.to_be_bytes();
    blk[0] = bytes[0];
    blk[1] = bytes[1];
    blk[2] = bytes[2];
    blk[3] = bytes[3];
    sub_bytes_block(&mut blk);
    let out = u32::from_be_bytes([blk[0], blk[1], blk[2], blk[3]]);
    ct_zeroize(&mut blk);
    out
}

#[inline(always)]
fn xtime(b: u8) -> u8 {
    let hi = ct_barrier_u8((b >> 7).wrapping_neg());
    (b << 1) ^ (0x1B & hi)
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: shift left by 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: shift left by 2
    let t0 = s[2];
    let t1 = s[6];
    s[2] = s[10];
    s[6] = s[14];
    s[10] = t0;
    s[14] = t1;
    // Row 3: shift left by 3 (right by 1)
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    let mut c = 0;
    while c < 16 {
        let a0 = s[c];
        let a1 = s[c + 1];
        let a2 = s[c + 2];
        let a3 = s[c + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[c] = a0 ^ t ^ xtime(a0 ^ a1);
        s[c + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[c + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[c + 3] = a3 ^ t ^ xtime(a3 ^ a0);
        c += 4;
    }
}

/// Auto-zeroizing AES-256 expanded round keys (15 rounds = 60 x u32).
pub struct Aes256 {
    rk: [u32; 60],
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        ct_zeroize_u32(&mut self.rk);
    }
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut rk = [0u32; 60];
        let mut i = 0;
        while i < 8 {
            let o = i * 4;
            rk[i] = u32::from_be_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
            i += 1;
        }
        let mut rcon: u8 = 0x01;
        let mut w = 8;
        while w < 60 {
            let mut temp = rk[w - 1];
            if (w & 7) == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((rcon as u32) << 24);
                rcon = xtime(rcon);
            } else if (w & 7) == 4 {
                temp = sub_word(temp);
            }
            rk[w] = rk[w - 8] ^ temp;
            w += 1;
        }
        Self { rk }
    }

    #[inline]
    fn add_round_key(&self, s: &mut [u8; 16], round: usize) {
        let base = round * 4;
        let mut col = 0;
        while col < 4 {
            let kb = self.rk[base + col].to_be_bytes();
            let o = col * 4;
            s[o] ^= kb[0];
            s[o + 1] ^= kb[1];
            s[o + 2] ^= kb[2];
            s[o + 3] ^= kb[3];
            col += 1;
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.add_round_key(block, 0);
        let mut r = 1;
        while r < 14 {
            sub_bytes_block(block);
            shift_rows(block);
            mix_columns(block);
            self.add_round_key(block, r);
            r += 1;
        }
        sub_bytes_block(block);
        shift_rows(block);
        self.add_round_key(block, 14);
    }
}

// ---------------------------------------------------------------------------
// Constant-Time Branchless GHASH over GF(2^128) (Zero Lookup Tables)
// ---------------------------------------------------------------------------

/// Constant-time multiplication in GF(2^128) mod x^128 + x^7 + x^2 + x + 1
/// using NIST SP 800-38D bit reflection (MSB = x^0, LSB = x^127).
#[inline]
fn gf128_mul(x_hi: u64, x_lo: u64, y_hi: u64, y_lo: u64) -> (u64, u64) {
    let mut z_hi: u64 = 0;
    let mut z_lo: u64 = 0;
    let mut v_hi = y_hi;
    let mut v_lo = y_lo;

    // Upper 64 bits of X (bits 0..63, MSB first)
    let mut i = 0;
    while i < 64 {
        let bit = (x_hi >> (63 - i)) & 1;
        let mask = ct_barrier_u64(bit.wrapping_neg());
        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;

        let lsb = ct_barrier_u64((v_lo & 1).wrapping_neg());
        v_lo = (v_lo >> 1) | (v_hi << 63);
        v_hi = (v_hi >> 1) ^ (0xE100_0000_0000_0000u64 & lsb);
        i += 1;
    }

    // Lower 64 bits of X (bits 64..127, MSB first)
    let mut j = 0;
    while j < 64 {
        let bit = (x_lo >> (63 - j)) & 1;
        let mask = ct_barrier_u64(bit.wrapping_neg());
        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;

        let lsb = ct_barrier_u64((v_lo & 1).wrapping_neg());
        v_lo = (v_lo >> 1) | (v_hi << 63);
        v_hi = (v_hi >> 1) ^ (0xE100_0000_0000_0000u64 & lsb);
        j += 1;
    }

    (z_hi, z_lo)
}

struct Ghash {
    // [h_hi, h_lo, y_hi, y_lo] stored in a contiguous array so Drop volatile-wipes `self` directly
    // (cannot be dead-store-eliminated by LLVM).
    state: [u64; 4],
}

impl Drop for Ghash {
    fn drop(&mut self) {
        crate::ct::ct_zeroize_u64(&mut self.state);
    }
}

impl Ghash {
    fn new(h: &[u8; 16]) -> Self {
        let h_hi = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let h_lo = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        Self { state: [h_hi, h_lo, 0, 0] }
    }

    #[inline]
    fn update_block(&mut self, blk: &[u8; 16]) {
        let b_hi = u64::from_be_bytes([blk[0], blk[1], blk[2], blk[3], blk[4], blk[5], blk[6], blk[7]]);
        let b_lo = u64::from_be_bytes([blk[8], blk[9], blk[10], blk[11], blk[12], blk[13], blk[14], blk[15]]);
        let (nh, nl) = gf128_mul(self.state[2] ^ b_hi, self.state[3] ^ b_lo, self.state[0], self.state[1]);
        self.state[2] = nh;
        self.state[3] = nl;
    }

    fn update_padded(&mut self, data: &[u8]) {
        let mut pos = 0;
        while pos + 16 <= data.len() {
            let mut blk = [0u8; 16];
            copy_bytes(&mut blk, &data[pos..pos + 16]);
            self.update_block(&blk);
            pos += 16;
        }
        if pos < data.len() {
            let mut blk = [0u8; 16];
            copy_bytes(&mut blk[..data.len() - pos], &data[pos..]);
            self.update_block(&blk);
        }
    }

    fn finalize(&mut self, aad_len: usize, ct_len: usize) -> [u8; 16] {
        let mut len_blk = [0u8; 16];
        let aad_bits = (aad_len as u64) << 3;
        let ct_bits = (ct_len as u64) << 3;
        copy_bytes(&mut len_blk[0..8], &aad_bits.to_be_bytes());
        copy_bytes(&mut len_blk[8..16], &ct_bits.to_be_bytes());
        self.update_block(&len_blk);
        let mut out = [0u8; 16];
        copy_bytes(&mut out[0..8], &self.state[2].to_be_bytes());
        copy_bytes(&mut out[8..16], &self.state[3].to_be_bytes());
        out
    }
}

#[inline]
fn inc32(counter: &mut [u8; 16]) {
    let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let next = c.wrapping_add(1).to_be_bytes();
    copy_bytes(&mut counter[12..16], &next);
}

/// Encrypt plaintext with constant-time AES-256-GCM (96-bit IV, 128-bit tag).
/// Uses runtime-CPUID AES-NI + PCLMULQDQ on x86_64 when `feature = "simd"` is active,
/// falling back automatically to the zero-table Boyar-Peralta bitsliced implementation.
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut [u8; 16],
) -> bool {
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_aesni_pclmul() {
            return unsafe {
                crate::simd::x86::aes256_gcm_encrypt_aesni(key, iv, aad, plaintext, ciphertext, tag)
            };
        }
    }
    aes256_gcm_encrypt_scalar(key, iv, aad, plaintext, ciphertext, tag)
}

/// Pure scalar bitsliced Boyar-Peralta AES-256-GCM encrypt (reference profile).
pub fn aes256_gcm_encrypt_scalar(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut [u8; 16],
) -> bool {
    if plaintext.len() != ciphertext.len() || !check_gcm_lengths(aad.len(), plaintext.len()) {
        return false;
    }
    let aes = Aes256::new(key);

    // H = E_K(0^128)
    let mut h = SecretBuf::<16>::zeroed();
    aes.encrypt_block(h.as_mut_array());
    let mut ghash = Ghash::new(h.as_array());
    h.zeroize();

    // J0 = IV || 0x00000001
    let mut j0 = [0u8; 16];
    copy_bytes(&mut j0[..12], iv);
    j0[15] = 1;

    let mut e_j0 = SecretBuf::from_array(j0);
    aes.encrypt_block(e_j0.as_mut_array());

    // GCTR encryption starting from inc32(J0)
    let mut ctr = j0;
    let mut pos = 0;
    let mut ks = SecretBuf::<16>::zeroed();
    while pos < plaintext.len() {
        inc32(&mut ctr);
        copy_bytes(ks.as_mut_slice(), &ctr);
        aes.encrypt_block(ks.as_mut_array());
        let take = if plaintext.len() - pos > 16 { 16 } else { plaintext.len() - pos };
        let ks_bytes = ks.as_slice();
        let mut i = 0;
        while i < take {
            ciphertext[pos + i] = plaintext[pos + i] ^ ks_bytes[i];
            i += 1;
        }
        pos += take;
    }

    // GHASH(AAD || pad || C || pad || len(AAD) || len(C))
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let s = ghash.finalize(aad.len(), ciphertext.len());

    let e_j0_bytes = e_j0.as_slice();
    let mut i = 0;
    while i < 16 {
        tag[i] = s[i] ^ e_j0_bytes[i];
        i += 1;
    }
    true
}

/// Decrypt and authenticate with constant-time AES-256-GCM.
/// Zeroizes `plaintext` before returning `false` if authentication fails.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext: &mut [u8],
) -> bool {
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_aesni_pclmul() {
            return unsafe {
                crate::simd::x86::aes256_gcm_decrypt_aesni(key, iv, aad, ciphertext, tag, plaintext)
            };
        }
    }
    aes256_gcm_decrypt_scalar(key, iv, aad, ciphertext, tag, plaintext)
}

/// Pure scalar bitsliced Boyar-Peralta AES-256-GCM decrypt (reference profile).
pub fn aes256_gcm_decrypt_scalar(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext: &mut [u8],
) -> bool {
    if ciphertext.len() != plaintext.len() || !check_gcm_lengths(aad.len(), ciphertext.len()) {
        ct_zeroize(plaintext);
        return false;
    }
    let aes = Aes256::new(key);

    let mut h = SecretBuf::<16>::zeroed();
    aes.encrypt_block(h.as_mut_array());
    let mut ghash = Ghash::new(h.as_array());
    h.zeroize();

    let mut j0 = [0u8; 16];
    copy_bytes(&mut j0[..12], iv);
    j0[15] = 1;

    let mut e_j0 = SecretBuf::from_array(j0);
    aes.encrypt_block(e_j0.as_mut_array());

    // Verify tag BEFORE releasing plaintext (Encrypt-then-MAC)
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let s = ghash.finalize(aad.len(), ciphertext.len());

    let mut expected_tag = SecretBuf::<16>::zeroed();
    {
        let e_j0_bytes = e_j0.as_slice();
        let exp_bytes = expected_tag.as_mut_slice();
        let mut i = 0;
        while i < 16 {
            exp_bytes[i] = s[i] ^ e_j0_bytes[i];
            i += 1;
        }
    }
    e_j0.zeroize();

    let ok = crate::ct::declassify_u8(ct_eq(expected_tag.as_slice(), tag));
    expected_tag.zeroize();

    if ok != 1 {
        ct_zeroize(plaintext);
        return false;
    }

    let mut ctr = j0;
    let mut pos = 0;
    let mut ks = SecretBuf::<16>::zeroed();
    while pos < ciphertext.len() {
        inc32(&mut ctr);
        copy_bytes(ks.as_mut_slice(), &ctr);
        aes.encrypt_block(ks.as_mut_array());
        let take = if ciphertext.len() - pos > 16 { 16 } else { ciphertext.len() - pos };
        let ks_bytes = ks.as_slice();
        let mut j = 0;
        while j < take {
            plaintext[pos + j] = ciphertext[pos + j] ^ ks_bytes[j];
            j += 1;
        }
        pos += take;
    }
    true
}

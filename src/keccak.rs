//! 100% From-Scratch FIPS 202 Keccak-f[1600], SHA3-256/512, SHAKE128/256,
//! NIST SP 800-185 cSHAKE256 / KMAC256, and Keccak-Duplex Hedged DRBG.
//!
//! Zero external hash libraries. Round constants are derived directly from
//! the FIPS 202 8-bit LFSR (x^8 + x^6 + x^5 + x^4 + 1) at compile time.

use crate::ct::{copy_bytes, ct_zeroize, ct_zeroize_u64};

/// Derive the 24 Keccak-f[1600] round constants from the FIPS 202 LFSR.
/// Nothing-up-my-sleeve: zero opaque constants.
pub const fn compute_keccak_rc() -> [u64; 24] {
    let mut rc = [0u64; 24];
    let mut lfsr: u8 = 0x01;
    let mut round = 0;
    while round < 24 {
        let mut val: u64 = 0;
        let mut j = 0;
        while j < 7 {
            let bit = lfsr & 1;
            let hi = (lfsr >> 7) & 1;
            lfsr = (lfsr << 1) ^ (0x71 * hi);
            if bit != 0 {
                val |= 1u64 << ((1usize << j) - 1);
            }
            j += 1;
        }
        rc[round] = val;
        round += 1;
    }
    rc
}

pub const KECCAK_RC: [u64; 24] = compute_keccak_rc();

/// Native 64-bit Keccak-f[1600] permutation (24 rounds, fully unrolled lane ops).
/// Compiles cleanly to WASM `i64.rotl` / x86-64 `rol` with zero branches or tables.
#[inline]
pub fn keccak_f1600(s: &mut [u64; 25]) {
    let mut s00 = s[0];  let mut s01 = s[1];  let mut s02 = s[2];  let mut s03 = s[3];  let mut s04 = s[4];
    let mut s05 = s[5];  let mut s06 = s[6];  let mut s07 = s[7];  let mut s08 = s[8];  let mut s09 = s[9];
    let mut s10 = s[10]; let mut s11 = s[11]; let mut s12 = s[12]; let mut s13 = s[13]; let mut s14 = s[14];
    let mut s15 = s[15]; let mut s16 = s[16]; let mut s17 = s[17]; let mut s18 = s[18]; let mut s19 = s[19];
    let mut s20 = s[20]; let mut s21 = s[21]; let mut s22 = s[22]; let mut s23 = s[23]; let mut s24 = s[24];

    let mut r = 0;
    while r < 24 {
        // Theta
        let c0 = s00 ^ s05 ^ s10 ^ s15 ^ s20;
        let c1 = s01 ^ s06 ^ s11 ^ s16 ^ s21;
        let c2 = s02 ^ s07 ^ s12 ^ s17 ^ s22;
        let c3 = s03 ^ s08 ^ s13 ^ s18 ^ s23;
        let c4 = s04 ^ s09 ^ s14 ^ s19 ^ s24;

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        s00 ^= d0; s05 ^= d0; s10 ^= d0; s15 ^= d0; s20 ^= d0;
        s01 ^= d1; s06 ^= d1; s11 ^= d1; s16 ^= d1; s21 ^= d1;
        s02 ^= d2; s07 ^= d2; s12 ^= d2; s17 ^= d2; s22 ^= d2;
        s03 ^= d3; s08 ^= d3; s13 ^= d3; s18 ^= d3; s23 ^= d3;
        s04 ^= d4; s09 ^= d4; s14 ^= d4; s19 ^= d4; s24 ^= d4;

        // Rho and Pi
        let b00 = s00;
        let b10 = s01.rotate_left(1);
        let b20 = s02.rotate_left(62);
        let b05 = s03.rotate_left(28);
        let b15 = s04.rotate_left(27);

        let b16 = s05.rotate_left(36);
        let b01 = s06.rotate_left(44);
        let b11 = s07.rotate_left(6);
        let b21 = s08.rotate_left(55);
        let b06 = s09.rotate_left(20);

        let b07 = s10.rotate_left(3);
        let b17 = s11.rotate_left(10);
        let b02 = s12.rotate_left(43);
        let b12 = s13.rotate_left(25);
        let b22 = s14.rotate_left(39);

        let b23 = s15.rotate_left(41);
        let b08 = s16.rotate_left(45);
        let b18 = s17.rotate_left(15);
        let b03 = s18.rotate_left(21);
        let b13 = s19.rotate_left(8);

        let b14 = s20.rotate_left(18);
        let b24 = s21.rotate_left(2);
        let b09 = s22.rotate_left(61);
        let b19 = s23.rotate_left(56);
        let b04 = s24.rotate_left(14);

        // Chi
        s00 = b00 ^ ((!b01) & b02);
        s01 = b01 ^ ((!b02) & b03);
        s02 = b02 ^ ((!b03) & b04);
        s03 = b03 ^ ((!b04) & b00);
        s04 = b04 ^ ((!b00) & b01);

        s05 = b05 ^ ((!b06) & b07);
        s06 = b06 ^ ((!b07) & b08);
        s07 = b07 ^ ((!b08) & b09);
        s08 = b08 ^ ((!b09) & b05);
        s09 = b09 ^ ((!b05) & b06);

        s10 = b10 ^ ((!b11) & b12);
        s11 = b11 ^ ((!b12) & b13);
        s12 = b12 ^ ((!b13) & b14);
        s13 = b13 ^ ((!b14) & b10);
        s14 = b14 ^ ((!b10) & b11);

        s15 = b15 ^ ((!b16) & b17);
        s16 = b16 ^ ((!b17) & b18);
        s17 = b17 ^ ((!b18) & b19);
        s18 = b18 ^ ((!b19) & b15);
        s19 = b19 ^ ((!b15) & b16);

        s20 = b20 ^ ((!b21) & b22);
        s21 = b21 ^ ((!b22) & b23);
        s22 = b22 ^ ((!b23) & b24);
        s23 = b23 ^ ((!b24) & b20);
        s24 = b24 ^ ((!b20) & b21);

        // Iota
        s00 ^= KECCAK_RC[r];

        r += 1;
    }

    s[0]  = s00; s[1]  = s01; s[2]  = s02; s[3]  = s03; s[4]  = s04;
    s[5]  = s05; s[6]  = s06; s[7]  = s07; s[8]  = s08; s[9]  = s09;
    s[10] = s10; s[11] = s11; s[12] = s12; s[13] = s13; s[14] = s14;
    s[15] = s15; s[16] = s16; s[17] = s17; s[18] = s18; s[19] = s19;
    s[20] = s20; s[21] = s21; s[22] = s22; s[23] = s23; s[24] = s24;
}

/// Auto-zeroizing Keccak sponge supporting SHA3, SHAKE, cSHAKE, and KMAC.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl Drop for Sponge {
    fn drop(&mut self) {
        ct_zeroize_u64(&mut self.state);
        self.pos = 0;
    }
}

impl Sponge {
    #[inline]
    pub const fn new(rate: usize) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
            squeezing: false,
        }
    }

    #[inline]
    pub fn sha3_256() -> Self {
        Self::new(136)
    }

    #[inline]
    pub fn sha3_512() -> Self {
        Self::new(72)
    }

    #[inline]
    pub fn shake128() -> Self {
        Self::new(168)
    }

    #[inline]
    pub fn shake256() -> Self {
        Self::new(136)
    }

    #[inline]
    pub fn absorb(&mut self, data: &[u8]) {
        debug_assert!(!self.squeezing);
        let mut i = 0;
        let len = data.len();
        let rate = self.rate;

        // Handle unaligned prefix
        while i < len && (self.pos & 7) != 0 {
            let lane = self.pos >> 3;
            let shift = (self.pos & 7) << 3;
            self.state[lane] ^= (data[i] as u64) << shift;
            self.pos += 1;
            i += 1;
            if self.pos == rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }

        // Fast 64-bit word absorption when aligned
        while i + 8 <= len {
            let w = u64::from_le_bytes([
                data[i], data[i + 1], data[i + 2], data[i + 3],
                data[i + 4], data[i + 5], data[i + 6], data[i + 7],
            ]);
            self.state[self.pos >> 3] ^= w;
            self.pos += 8;
            i += 8;
            if self.pos == rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }

        // Handle trailing bytes
        while i < len {
            let lane = self.pos >> 3;
            let shift = (self.pos & 7) << 3;
            self.state[lane] ^= (data[i] as u64) << shift;
            self.pos += 1;
            i += 1;
            if self.pos == rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    #[inline]
    pub fn absorb_byte(&mut self, b: u8) {
        let lane = self.pos >> 3;
        let shift = (self.pos & 7) << 3;
        self.state[lane] ^= (b as u64) << shift;
        self.pos += 1;
        if self.pos == self.rate {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
    }

    /// Finalize absorption with FIPS 202 / SP 800-185 domain separator byte
    /// (0x06 for SHA3, 0x1F for SHAKE, 0x04 for cSHAKE/KMAC).
    #[inline]
    pub fn finalize(&mut self, domain_sep: u8) {
        debug_assert!(!self.squeezing);
        let lane = self.pos >> 3;
        let shift = (self.pos & 7) << 3;
        self.state[lane] ^= (domain_sep as u64) << shift;

        let last = self.rate - 1;
        self.state[last >> 3] ^= 0x80u64 << ((last & 7) << 3);

        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        debug_assert!(self.squeezing);
        let mut i = 0;
        let len = out.len();
        let rate = self.rate;

        while i < len {
            if self.pos == rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if (self.pos & 7) == 0 && i + 8 <= len {
                let bytes = self.state[self.pos >> 3].to_le_bytes();
                copy_bytes(&mut out[i..i + 8], &bytes);
                self.pos += 8;
                i += 8;
            } else {
                let lane = self.pos >> 3;
                let shift = (self.pos & 7) << 3;
                out[i] = (self.state[lane] >> shift) as u8;
                self.pos += 1;
                i += 1;
            }
        }
    }

    /// Squeeze one full rate block (168 bytes for SHAKE128, 136 bytes for SHAKE256).
    #[inline]
    pub fn squeeze_block(&mut self, block: &mut [u8]) {
        debug_assert!(self.squeezing);
        debug_assert_eq!(self.pos, 0);
        debug_assert_eq!(block.len(), self.rate);
        let lanes = self.rate >> 3;
        let mut k = 0;
        while k < lanes {
            let bytes = self.state[k].to_le_bytes();
            let o = k << 3;
            copy_bytes(&mut block[o..o + 8], &bytes);
            k += 1;
        }
        keccak_f1600(&mut self.state);
    }

    pub fn zeroize(&mut self) {
        ct_zeroize_u64(&mut self.state);
        self.pos = 0;
        self.squeezing = false;
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = Sponge::sha3_256();
    sp.absorb(data);
    sp.finalize(0x06);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut sp = Sponge::sha3_512();
    sp.absorb(data);
    sp.finalize(0x06);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

pub fn shake128(data: &[u8], out: &mut [u8]) {
    let mut sp = Sponge::shake128();
    sp.absorb(data);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut sp = Sponge::shake256();
    sp.absorb(data);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

// ---------------------------------------------------------------------------
// NIST SP 800-185: left_encode, right_encode, bytepad, cSHAKE256, KMAC256
// ---------------------------------------------------------------------------

fn encode_int_be(mut x: u64, buf: &mut [u8; 9]) -> usize {
    if x == 0 {
        buf[0] = 0;
        return 1;
    }
    let mut tmp = [0u8; 8];
    let mut n = 0;
    while x > 0 {
        tmp[n] = (x & 0xFF) as u8;
        x >>= 8;
        n += 1;
    }
    let mut i = 0;
    while i < n {
        buf[i] = tmp[n - 1 - i];
        i += 1;
    }
    n
}

fn absorb_left_encode(sp: &mut Sponge, x: u64) -> usize {
    let mut digits = [0u8; 9];
    let n = encode_int_be(x, &mut digits);
    sp.absorb_byte(n as u8);
    sp.absorb(&digits[..n]);
    1 + n
}

fn absorb_right_encode(sp: &mut Sponge, x: u64) -> usize {
    let mut digits = [0u8; 9];
    let n = encode_int_be(x, &mut digits);
    sp.absorb(&digits[..n]);
    sp.absorb_byte(n as u8);
    n + 1
}

fn absorb_encode_string(sp: &mut Sponge, s: &[u8]) -> usize {
    let bit_len = (s.len() as u64) << 3;
    let n = absorb_left_encode(sp, bit_len);
    sp.absorb(s);
    n + s.len()
}

fn absorb_pad_to_rate(sp: &mut Sponge, w: usize) {
    if sp.pos != 0 {
        let pad = w - sp.pos;
        let zeros = [0u8; 136];
        sp.absorb(&zeros[..pad]);
    }
}

/// NIST SP 800-185 cSHAKE256 (returns fixed-length or XOF output).
pub fn cshake256(func_name: &[u8], customization: &[u8], data: &[u8], out: &mut [u8]) {
    if func_name.is_empty() && customization.is_empty() {
        shake256(data, out);
        return;
    }
    let mut sp = Sponge::shake256();
    absorb_left_encode(&mut sp, 136);
    absorb_encode_string(&mut sp, func_name);
    absorb_encode_string(&mut sp, customization);
    absorb_pad_to_rate(&mut sp, 136);
    sp.absorb(data);
    sp.finalize(0x04);
    sp.squeeze(out);
}

/// NIST SP 800-185 KMAC256(K, X, L, S) where L = out.len() * 8 bits.
pub fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    let mut sp = Sponge::shake256();
    // bytepad(encode_string("KMAC") || encode_string(S), 136)
    absorb_left_encode(&mut sp, 136);
    absorb_encode_string(&mut sp, b"KMAC");
    absorb_encode_string(&mut sp, customization);
    absorb_pad_to_rate(&mut sp, 136);

    // bytepad(encode_string(K), 136)
    absorb_left_encode(&mut sp, 136);
    absorb_encode_string(&mut sp, key);
    absorb_pad_to_rate(&mut sp, 136);

    // X || right_encode(L)
    sp.absorb(data);
    absorb_right_encode(&mut sp, (out.len() as u64) << 3);

    sp.finalize(0x04);
    sp.squeeze(out);
}

/// Streaming KMAC256 builder for multi-part domain-separated MACs and KDFs.
pub struct Kmac256 {
    sp: Sponge,
}

impl Kmac256 {
    pub fn new(key: &[u8], customization: &[u8]) -> Self {
        let mut sp = Sponge::shake256();
        absorb_left_encode(&mut sp, 136);
        absorb_encode_string(&mut sp, b"KMAC");
        absorb_encode_string(&mut sp, customization);
        absorb_pad_to_rate(&mut sp, 136);

        absorb_left_encode(&mut sp, 136);
        absorb_encode_string(&mut sp, key);
        absorb_pad_to_rate(&mut sp, 136);

        Self { sp }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sp.absorb(data);
    }

    pub fn finalize(mut self, out: &mut [u8]) {
        absorb_right_encode(&mut self.sp, (out.len() as u64) << 3);
        self.sp.finalize(0x04);
        self.sp.squeeze(out);
    }
}

// ---------------------------------------------------------------------------
// Keccak-Duplex Hedged DRBG (Backtracking-Resistant SpongePRNG)
// ---------------------------------------------------------------------------

/// Sponge-based DRBG with 512-bit capacity (rate = 136 bytes = 1088 bits).
/// Every generate call ratchets the internal state (overwriting the rate with
/// zeros and permuting) so compromise of later state cannot recover past outputs.
pub struct SpongeDrbg {
    state: [u64; 25],
    counter: u64,
    requests_since_reseed: u64,
    seeded: bool,
}

impl Drop for SpongeDrbg {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SpongeDrbg {
    /// Maximum generate calls permitted before mandatory reseed (2^20).
    pub const MAX_REQUESTS_BEFORE_RESEED: u64 = 1u64 << 20;
    /// Minimum OS entropy length required for seeding/reseeding (256 bits).
    pub const MIN_ENTROPY_BYTES: usize = 32;

    pub const fn new() -> Self {
        Self {
            state: [0u64; 25],
            counter: 0,
            requests_since_reseed: 0,
            seeded: false,
        }
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    pub fn zeroize(&mut self) {
        ct_zeroize_u64(&mut self.state);
        self.counter = 0;
        self.requests_since_reseed = 0;
        self.seeded = false;
    }

    fn absorb_duplex(&mut self, domain: u8, input: &[u8]) {
        // Duplex rate = 128 bytes (16 lanes) + 1 domain/pad lane (lane 16) = 136 bytes rate, 512-bit capacity.
        let mut offset = 0;
        loop {
            let chunk = if input.len() - offset > 128 {
                128
            } else {
                input.len() - offset
            };
            let mut i = 0;
            while i < chunk {
                let lane = i >> 3;
                let shift = (i & 7) << 3;
                self.state[lane] ^= (input[offset + i] as u64) << shift;
                i += 1;
            }
            // Domain separator + pad10*1 within rate
            self.state[chunk >> 3] ^= (domain as u64) << ((chunk & 7) << 3);
            self.state[16] ^= 0x80u64 << 56;
            keccak_f1600(&mut self.state);
            offset += chunk;
            if offset >= input.len() {
                break;
            }
        }
    }

    /// Seed or reseed the DRBG with raw OS entropy (>= 32 bytes) and optional personalization.
    /// Returns `false` if `entropy.len() < MIN_ENTROPY_BYTES` (leaving `seeded` unchanged).
    pub fn reseed(&mut self, entropy: &[u8], personalization: &[u8]) -> bool {
        if entropy.len() < Self::MIN_ENTROPY_BYTES {
            return false;
        }
        self.counter = self.counter.wrapping_add(1);
        let ctr = self.counter.to_le_bytes();
        self.absorb_duplex(0x11, &ctr);
        self.absorb_duplex(0x12, entropy);
        if !personalization.is_empty() {
            self.absorb_duplex(0x13, personalization);
        }
        self.requests_since_reseed = 0;
        self.seeded = true;
        true
    }

    /// Generate `out.len()` pseudorandom bytes, optionally hedged with `extra_input`,
    /// then ratchet (forget) the rate lanes for backtracking resistance.
    /// Returns `false` if unseeded or if the mandatory reseed ceiling has been reached.
    pub fn generate(&mut self, extra_input: &[u8], out: &mut [u8]) -> bool {
        if !self.seeded || self.requests_since_reseed >= Self::MAX_REQUESTS_BEFORE_RESEED {
            return false;
        }
        self.requests_since_reseed += 1;
        self.counter = self.counter.wrapping_add(1);
        let ctr = self.counter.to_le_bytes();
        self.absorb_duplex(0x21, &ctr);
        if !extra_input.is_empty() {
            self.absorb_duplex(0x22, extra_input);
        }

        let mut offset = 0;
        let mut blk = [0u8; 128];
        while offset < out.len() {
            let mut k = 0;
            while k < 16 {
                let b = self.state[k].to_le_bytes();
                copy_bytes(&mut blk[k * 8..k * 8 + 8], &b);
                k += 1;
            }
            let take = if out.len() - offset > 128 { 128 } else { out.len() - offset };
            copy_bytes(&mut out[offset..offset + take], &blk[..take]);
            offset += take;

            // Ratchet: overwrite rate with 0 and permute (forward security)
            let mut j = 0;
            while j < 17 {
                self.state[j] = 0;
                j += 1;
            }
            self.state[16] ^= 0x80u64 << 56;
            keccak_f1600(&mut self.state);
        }
        ct_zeroize(&mut blk);
        true
    }
}

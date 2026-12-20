//! Zero-dependency secret-typed constant-time primitives.
//!
//! Values wrapped in `SecretU8`, `SecretU32`, `SecretI32`, or `SecretU64` intentionally
//! DO NOT implement `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Div`, `Rem`, `Display`, or
//! `Debug`. Any accidental branch, comparison, division, or formatting on a secret value
//! fails at compile time.

use crate::ct::{
    ct_barrier_u16, ct_barrier_u32, ct_barrier_u64, ct_barrier_u8, ct_eq_u32, ct_select_i32,
    ct_select_u32, ct_ult_u32, ct_zeroize, ct_zeroize_i32, ct_zeroize_u32, ct_zeroize_u64,
};

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SecretU8(u8);

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SecretU16(u16);

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SecretU32(u32);

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SecretI32(i32);

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SecretU64(u64);

/// Constant-time choice flag (`0` = false, `1` = true). Cannot be used directly in `if`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Choice(u32);

impl Choice {
    #[inline(always)]
    pub fn from_u32_lsb(bit: u32) -> Self {
        Self(ct_barrier_u32(bit & 1))
    }

    #[inline(always)]
    pub fn not(self) -> Self {
        Self(ct_barrier_u32(self.0 ^ 1))
    }

    #[inline(always)]
    pub fn and(self, rhs: Self) -> Self {
        Self(ct_barrier_u32(self.0 & rhs.0))
    }

    #[inline(always)]
    pub fn or(self, rhs: Self) -> Self {
        Self(ct_barrier_u32(self.0 | rhs.0))
    }

    #[inline(always)]
    pub fn unwrap_u32(self) -> u32 {
        ct_barrier_u32(self.0)
    }

    /// Explicitly declassify a boolean decision at a protocol boundary (e.g., final
    /// authentication tag verdict or Fiat-Shamir rejection-loop continue).
    #[inline(always)]
    pub fn declassify_bool(self) -> bool {
        ct_barrier_u32(self.0) == 1
    }
}

impl SecretU8 {
    #[inline(always)]
    pub fn new(v: u8) -> Self {
        Self(ct_barrier_u8(v))
    }

    #[inline(always)]
    pub fn declassify(self) -> u8 {
        ct_barrier_u8(self.0)
    }

    #[inline(always)]
    pub fn ct_eq(self, rhs: Self) -> Choice {
        Choice::from_u32_lsb(ct_eq_u32(self.0 as u32, rhs.0 as u32))
    }

    #[inline(always)]
    pub fn ct_select(cond: Choice, a: Self, b: Self) -> Self {
        let mask = ct_barrier_u8((cond.0 as u8).wrapping_neg());
        Self((a.0 & mask) | (b.0 & !mask))
    }
}

impl SecretU16 {
    #[inline(always)]
    pub fn new(v: u16) -> Self {
        Self(ct_barrier_u16(v))
    }

    #[inline(always)]
    pub fn declassify(self) -> u16 {
        ct_barrier_u16(self.0)
    }

    #[inline(always)]
    pub fn ct_lt(self, rhs: Self) -> Choice {
        Choice::from_u32_lsb(ct_ult_u32(self.0 as u32, rhs.0 as u32))
    }

    #[inline(always)]
    pub fn ct_select(cond: Choice, a: Self, b: Self) -> Self {
        let mask = ct_barrier_u16((cond.0 as u16).wrapping_neg());
        Self((a.0 & mask) | (b.0 & !mask))
    }
}

impl SecretU32 {
    #[inline(always)]
    pub fn new(v: u32) -> Self {
        Self(ct_barrier_u32(v))
    }

    #[inline(always)]
    pub fn declassify(self) -> u32 {
        ct_barrier_u32(self.0)
    }

    #[inline(always)]
    pub fn ct_eq(self, rhs: Self) -> Choice {
        Choice::from_u32_lsb(ct_eq_u32(self.0, rhs.0))
    }

    #[inline(always)]
    pub fn ct_lt(self, rhs: Self) -> Choice {
        Choice::from_u32_lsb(ct_ult_u32(self.0, rhs.0))
    }

    #[inline(always)]
    pub fn ct_select(cond: Choice, a: Self, b: Self) -> Self {
        Self(ct_select_u32(cond.0, a.0, b.0))
    }
}

impl SecretI32 {
    #[inline(always)]
    pub fn new(v: i32) -> Self {
        Self(ct_barrier_u32(v as u32) as i32)
    }

    #[inline(always)]
    pub fn declassify(self) -> i32 {
        ct_barrier_u32(self.0 as u32) as i32
    }

    #[inline(always)]
    pub fn ct_abs(self) -> SecretU32 {
        let x = self.0;
        let m = ct_barrier_u32((x >> 31) as u32) as i32;
        SecretU32::new((x ^ m).wrapping_sub(m) as u32)
    }

    #[inline(always)]
    pub fn ct_select(cond: Choice, a: Self, b: Self) -> Self {
        Self(ct_select_i32(cond.0, a.0, b.0))
    }
}

impl SecretU64 {
    #[inline(always)]
    pub fn new(v: u64) -> Self {
        Self(ct_barrier_u64(v))
    }

    #[inline(always)]
    pub fn declassify(self) -> u64 {
        ct_barrier_u64(self.0)
    }

    #[inline(always)]
    pub fn ct_cswap(cond: Choice, a: &mut Self, b: &mut Self) {
        let mask = ct_barrier_u64((cond.0 as u64).wrapping_neg());
        let x = (a.0 ^ b.0) & mask;
        a.0 ^= x;
        b.0 ^= x;
    }
}

/// Fixed-size secret byte buffer that volatile-zeroizes on drop.
pub struct SecretBuf<const N: usize>([u8; N]);

impl<const N: usize> SecretBuf<N> {
    #[inline]
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }

    #[inline]
    pub fn from_array(arr: [u8; N]) -> Self {
        Self(arr)
    }

    #[inline]
    pub fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    #[inline]
    pub fn as_mut_array(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    #[inline]
    pub fn zeroize(&mut self) {
        ct_zeroize(&mut self.0);
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    fn drop(&mut self) {
        ct_zeroize(&mut self.0);
    }
}

/// Helper to volatile-zeroize arrays of secret integers.
#[inline]
pub fn zeroize_secret_u32s(buf: &mut [u32]) {
    ct_zeroize_u32(buf);
}

#[inline]
pub fn zeroize_secret_i32s(buf: &mut [i32]) {
    ct_zeroize_i32(buf);
}

#[inline]
pub fn zeroize_secret_u64s(buf: &mut [u64]) {
    ct_zeroize_u64(buf);
}

//! 100% From-Scratch NIST FIPS 205 SLH-DSA-SHAKE-256s (CNSA 2.0 Category 5).
//!
//! Stateless Hash-Based Signatures built PURELY on our from-scratch SHAKE256:
//! - ZERO polynomials
//! - ZERO lattices
//! - ZERO elliptic curves
//! Survives even a simultaneous mathematical breakthrough against both ECC and lattices.
//!
//! Parameters (FIPS 205 Table 2, SLH-DSA-SHAKE-256s):
//!   n = 32, h = 64, d = 8, h' = 8, a = 14, k = 22, w = 16 (lg_w = 4),
//!   len1 = 64, len2 = 3, len = 67, m = 47.
//!   pk = 64 B, sk = 128 B, sig = 29,792 B.
//!
//! Uses single-pass iterative treehash (zero recursion, < 1 KB stack) so each leaf
//! is evaluated exactly once per tree.

use crate::ct::{copy_bytes, ct_eq, ct_zeroize};
use crate::keccak::Sponge;

pub const N: usize = 32;
pub const H: usize = 64;
pub const D: usize = 8;
pub const HP: usize = 8; // h / d
pub const A: usize = 14; // FORS tree height
pub const K: usize = 22; // FORS trees
pub const W: usize = 16;
pub const LEN1: usize = 64;
pub const LEN2: usize = 3;
pub const LEN: usize = 67;
pub const M_BYTES: usize = 47; // ceil(22*14/8)=39 + ceil(56/8)=7 + ceil(8/8)=1

pub const PK_BYTES: usize = 2 * N; // 64
pub const SK_BYTES: usize = 4 * N; // 128
pub const SIG_BYTES: usize = N + K * (1 + A) * N + (H + D * LEN) * N; // 29792

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// 32-byte FIPS 205 Address (big-endian, full format for SHAKE parameter sets).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    const fn new() -> Self {
        Self([0u8; 32])
    }

    #[inline]
    fn set_layer(&mut self, layer: u32) {
        copy_bytes(&mut self.0[0..4], &layer.to_be_bytes());
    }

    #[inline]
    fn set_tree(&mut self, tree: u64) {
        self.0[4] = 0;
        self.0[5] = 0;
        self.0[6] = 0;
        self.0[7] = 0;
        copy_bytes(&mut self.0[8..16], &tree.to_be_bytes());
    }

    #[inline]
    fn set_type_and_clear(&mut self, ty: u32) {
        copy_bytes(&mut self.0[16..20], &ty.to_be_bytes());
        let mut i = 20;
        while i < 32 {
            self.0[i] = 0;
            i += 1;
        }
    }

    #[inline]
    fn set_keypair(&mut self, kp: u32) {
        copy_bytes(&mut self.0[20..24], &kp.to_be_bytes());
    }

    #[inline]
    fn set_chain(&mut self, chain: u32) {
        copy_bytes(&mut self.0[24..28], &chain.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        copy_bytes(&mut self.0[24..28], &height.to_be_bytes());
    }

    #[inline]
    fn set_hash(&mut self, hash: u32) {
        copy_bytes(&mut self.0[28..32], &hash.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, idx: u32) {
        copy_bytes(&mut self.0[28..32], &idx.to_be_bytes());
    }

    #[inline]
    fn get_keypair(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }
}

// ---------------------------------------------------------------------------
// FIPS 205 §11.1 SHAKE256 Tweakable Hash Functions
// ---------------------------------------------------------------------------

#[inline]
fn prf(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs, out: &mut [u8; N]) {
    let mut sp = Sponge::shake256();
    sp.absorb(pk_seed);
    sp.absorb(&adrs.0);
    sp.absorb(sk_seed);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

#[inline]
fn f_hash(pk_seed: &[u8; N], adrs: &Adrs, inp: &[u8; N], out: &mut [u8; N]) {
    let mut sp = Sponge::shake256();
    sp.absorb(pk_seed);
    sp.absorb(&adrs.0);
    sp.absorb(inp);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

#[inline]
fn h_hash(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N], out: &mut [u8; N]) {
    let mut sp = Sponge::shake256();
    sp.absorb(pk_seed);
    sp.absorb(&adrs.0);
    sp.absorb(left);
    sp.absorb(right);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

fn prf_msg_pure(
    sk_prf: &[u8; N],
    opt_rand: &[u8; N],
    ctx: Option<&[u8]>,
    msg: &[u8],
    out: &mut [u8; N],
) {
    let mut sp = Sponge::shake256();
    sp.absorb(sk_prf);
    sp.absorb(opt_rand);
    if let Some(c) = ctx {
        sp.absorb_byte(0x00);
        sp.absorb_byte(c.len() as u8);
        sp.absorb(c);
    }
    sp.absorb(msg);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

fn h_msg_pure(
    r: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    ctx: Option<&[u8]>,
    msg: &[u8],
    out: &mut [u8; M_BYTES],
) {
    let mut sp = Sponge::shake256();
    sp.absorb(r);
    sp.absorb(pk_seed);
    sp.absorb(pk_root);
    if let Some(c) = ctx {
        sp.absorb_byte(0x00);
        sp.absorb_byte(c.len() as u8);
        sp.absorb(c);
    }
    sp.absorb(msg);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

// ---------------------------------------------------------------------------
// WOTS+ (FIPS 205 §5, w = 16, len = 67)
// ---------------------------------------------------------------------------

#[inline]
fn wots_chain(x: &[u8; N], start: u32, steps: u32, pk_seed: &[u8; N], adrs: &mut Adrs, out: &mut [u8; N]) {
    *out = *x;
    let mut i = start;
    let end = start + steps;
    while i < end {
        adrs.set_hash(i);
        let cur = *out;
        f_hash(pk_seed, adrs, &cur, out);
        i += 1;
    }
}

/// Convert 32-byte message into 67 base-16 WOTS+ chain lengths (64 msg + 3 checksum).
fn wots_msg_to_lengths(msg: &[u8; N], lengths: &mut [u32; LEN]) {
    let mut csum: u32 = 0;
    let mut i = 0;
    while i < N {
        let hi = (msg[i] >> 4) as u32;
        let lo = (msg[i] & 0x0F) as u32;
        lengths[2 * i] = hi;
        lengths[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
        i += 1;
    }
    lengths[64] = (csum >> 8) & 0x0F;
    lengths[65] = (csum >> 4) & 0x0F;
    lengths[66] = csum & 0x0F;
}

/// FIPS 205 Algorithm 6: wots_pkGen (streams all 67 chain ends directly into T_l!).
fn wots_pk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, pk_out: &mut [u8; N]) {
    let kp = adrs.get_keypair();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(kp);

    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_keypair(kp);

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(kp);

    let mut tl = Sponge::shake256();
    tl.absorb(pk_seed);
    tl.absorb(&pk_adrs.0);

    let mut sk_i = [0u8; N];
    let mut pk_i = [0u8; N];
    let mut i = 0u32;
    while i < LEN as u32 {
        sk_adrs.set_chain(i);
        prf(pk_seed, sk_seed, &sk_adrs, &mut sk_i);
        hash_adrs.set_chain(i);
        wots_chain(&sk_i, 0, (W - 1) as u32, pk_seed, &mut hash_adrs, &mut pk_i);
        tl.absorb(&pk_i);
        i += 1;
    }
    ct_zeroize(&mut sk_i);
    tl.finalize(0x1F);
    tl.squeeze(pk_out);
}

/// FIPS 205 Algorithm 7: wots_sign -> writes LEN * N = 2144 bytes.
fn wots_sign(msg: &[u8; N], sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, sig_out: &mut [u8]) {
    let mut lengths = [0u32; LEN];
    wots_msg_to_lengths(msg, &mut lengths);

    let kp = adrs.get_keypair();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(kp);

    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_keypair(kp);

    let mut sk_i = [0u8; N];
    let mut sig_i = [0u8; N];
    let mut i = 0usize;
    while i < LEN {
        sk_adrs.set_chain(i as u32);
        prf(pk_seed, sk_seed, &sk_adrs, &mut sk_i);
        hash_adrs.set_chain(i as u32);
        wots_chain(&sk_i, 0, lengths[i], pk_seed, &mut hash_adrs, &mut sig_i);
        copy_bytes(&mut sig_out[i * N..(i + 1) * N], &sig_i);
        i += 1;
    }
    ct_zeroize(&mut sk_i);
}

/// FIPS 205 Algorithm 8: wots_pkFromSig.
fn wots_pk_from_sig(sig: &[u8], msg: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, pk_out: &mut [u8; N]) {
    let mut lengths = [0u32; LEN];
    wots_msg_to_lengths(msg, &mut lengths);

    let kp = adrs.get_keypair();
    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_keypair(kp);

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(kp);

    let mut tl = Sponge::shake256();
    tl.absorb(pk_seed);
    tl.absorb(&pk_adrs.0);

    let mut sig_i = [0u8; N];
    let mut tmp_i = [0u8; N];
    let mut i = 0usize;
    while i < LEN {
        copy_bytes(&mut sig_i, &sig[i * N..(i + 1) * N]);
        hash_adrs.set_chain(i as u32);
        wots_chain(
            &sig_i,
            lengths[i],
            (W as u32 - 1) - lengths[i],
            pk_seed,
            &mut hash_adrs,
            &mut tmp_i,
        );
        tl.absorb(&tmp_i);
        i += 1;
    }
    tl.finalize(0x1F);
    tl.squeeze(pk_out);
}

// ---------------------------------------------------------------------------
// XMSS (FIPS 205 §6, h' = 8 -> 256 leaves, single-pass iterative treehash)
// ---------------------------------------------------------------------------

/// Compute XMSS root AND (optionally) the `HP = 8` sibling authentication path nodes
/// for `target_leaf` in a single bottom-up pass (256 WOTS+ keys evaluated once).
fn xmss_treehash(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    target_leaf: Option<u32>,
    root_out: &mut [u8; N],
    mut auth_out: Option<&mut [u8]>,
) {
    let mut stack = [[0u8; N]; HP + 1];
    let mut heights = [0u32; HP + 1];
    let mut top: usize = 0;

    let mut wots_adrs = Adrs::new();
    wots_adrs.set_layer(layer);
    wots_adrs.set_tree(tree);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(layer);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type_and_clear(ADRS_TREE);

    let num_leaves = 1u32 << HP;
    let mut leaf = 0u32;
    while leaf < num_leaves {
        wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        wots_adrs.set_keypair(leaf);
        let mut node = [0u8; N];
        wots_pk_gen(sk_seed, pk_seed, &wots_adrs, &mut node);

        let mut h = 0u32;
        let mut idx = leaf;
        if let Some(target) = target_leaf {
            if idx == (target ^ 1) {
                if let Some(ref mut auth) = auth_out {
                    copy_bytes(&mut auth[0..N], &node);
                }
            }
        }

        while top > 0 && heights[top - 1] == h {
            let left = stack[top - 1];
            top -= 1;
            idx >>= 1;
            h += 1;
            tree_adrs.set_tree_height(h);
            tree_adrs.set_tree_index(idx);
            let right = node;
            h_hash(pk_seed, &tree_adrs, &left, &right, &mut node);

            if let Some(target) = target_leaf {
                if h < HP as u32 && idx == ((target >> h) ^ 1) {
                    if let Some(ref mut auth) = auth_out {
                        let o = (h as usize) * N;
                        copy_bytes(&mut auth[o..o + N], &node);
                    }
                }
            }
        }
        stack[top] = node;
        heights[top] = h;
        top += 1;
        leaf += 1;
    }
    *root_out = stack[0];
}

/// FIPS 205 Algorithm 11: xmss_pkFromSig.
fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    root_out: &mut [u8; N],
) {
    let mut adrs = Adrs::new();
    adrs.set_layer(layer);
    adrs.set_tree(tree);
    adrs.set_type_and_clear(ADRS_WOTS_HASH);
    adrs.set_keypair(idx);

    let mut node = [0u8; N];
    wots_pk_from_sig(&sig_xmss[0..LEN * N], msg, pk_seed, &adrs, &mut node);

    adrs.set_type_and_clear(ADRS_TREE);
    let auth = &sig_xmss[LEN * N..LEN * N + HP * N];
    let mut sib = [0u8; N];
    let mut cur_idx = idx;
    let mut k = 0usize;
    while k < HP {
        copy_bytes(&mut sib, &auth[k * N..(k + 1) * N]);
        adrs.set_tree_height((k + 1) as u32);
        adrs.set_tree_index(cur_idx >> 1);
        let cur = node;
        if (cur_idx & 1) == 0 {
            h_hash(pk_seed, &adrs, &cur, &sib, &mut node);
        } else {
            h_hash(pk_seed, &adrs, &sib, &cur, &mut node);
        }
        cur_idx >>= 1;
        k += 1;
    }
    *root_out = node;
}

// ---------------------------------------------------------------------------
// FORS (FIPS 205 §8, k = 22 trees, a = 14 height -> 16384 leaves/tree)
// ---------------------------------------------------------------------------

/// Extract `K = 22` 14-bit big-endian indices from `md[0..39]` (FIPS 205 Algorithm 4).
fn fors_extract_indices(md: &[u8], indices: &mut [u32; K]) {
    let mut in_idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u32;
    let mut i = 0usize;
    while i < K {
        while bits < A as u32 {
            total = (total << 8) | (md[in_idx] as u32);
            in_idx += 1;
            bits += 8;
        }
        bits -= A as u32;
        indices[i] = (total >> bits) & ((1u32 << A) - 1);
        i += 1;
    }
}

/// Compute one FORS tree's secret value, auth path (`A = 14` nodes), and root in a single pass.
fn fors_tree_sign(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    tree_addr: u64,
    keypair: u32,
    tree_idx_k: u32,
    target_idx: u32,
    sk_val_out: &mut [u8; N],
    auth_out: &mut [u8],
    root_out: &mut [u8; N],
) {
    let mut stack = [[0u8; N]; A + 1];
    let mut heights = [0u32; A + 1];
    let mut top: usize = 0;

    let mut sk_adrs = Adrs::new();
    sk_adrs.set_layer(0);
    sk_adrs.set_tree(tree_addr);
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_keypair(keypair);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(0);
    tree_adrs.set_tree(tree_addr);
    tree_adrs.set_type_and_clear(ADRS_FORS_TREE);
    tree_adrs.set_keypair(keypair);

    let base = tree_idx_k << A;
    let num_leaves = 1u32 << A;
    let mut leaf = 0u32;
    let mut sk_leaf = [0u8; N];
    let mut node = [0u8; N];

    while leaf < num_leaves {
        let global_leaf = base + leaf;
        sk_adrs.set_tree_index(global_leaf);
        prf(pk_seed, sk_seed, &sk_adrs, &mut sk_leaf);

        if leaf == target_idx {
            *sk_val_out = sk_leaf;
        }

        tree_adrs.set_tree_height(0);
        tree_adrs.set_tree_index(global_leaf);
        f_hash(pk_seed, &tree_adrs, &sk_leaf, &mut node);

        let mut h = 0u32;
        let mut idx = leaf;
        if idx == (target_idx ^ 1) {
            copy_bytes(&mut auth_out[0..N], &node);
        }

        while top > 0 && heights[top - 1] == h {
            let left = stack[top - 1];
            top -= 1;
            idx >>= 1;
            h += 1;
            tree_adrs.set_tree_height(h);
            tree_adrs.set_tree_index((tree_idx_k << (A as u32 - h)) + idx);
            let right = node;
            h_hash(pk_seed, &tree_adrs, &left, &right, &mut node);

            if h < A as u32 && idx == ((target_idx >> h) ^ 1) {
                let o = (h as usize) * N;
                copy_bytes(&mut auth_out[o..o + N], &node);
            }
        }
        stack[top] = node;
        heights[top] = h;
        top += 1;
        leaf += 1;
    }
    ct_zeroize(&mut sk_leaf);
    *root_out = stack[0];
}

/// FIPS 205 Algorithm 16: fors_sign (writes K*(1+A)*N = 10560 bytes AND returns FORS pk directly!).
fn fors_sign_and_pk(
    md: &[u8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    tree_addr: u64,
    keypair: u32,
    sig_fors_out: &mut [u8],
    fors_pk_out: &mut [u8; N],
) {
    let mut indices = [0u32; K];
    fors_extract_indices(md, &mut indices);

    let mut roots_adrs = Adrs::new();
    roots_adrs.set_layer(0);
    roots_adrs.set_tree(tree_addr);
    roots_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    roots_adrs.set_keypair(keypair);

    let mut tl = Sponge::shake256();
    tl.absorb(pk_seed);
    tl.absorb(&roots_adrs.0);

    let stride = (1 + A) * N;
    let mut sk_val = [0u8; N];
    let mut root_i = [0u8; N];
    let mut i = 0usize;
    while i < K {
        let base = i * stride;
        fors_tree_sign(
            sk_seed,
            pk_seed,
            tree_addr,
            keypair,
            i as u32,
            indices[i],
            &mut sk_val,
            &mut sig_fors_out[base + N..base + stride],
            &mut root_i,
        );
        copy_bytes(&mut sig_fors_out[base..base + N], &sk_val);
        tl.absorb(&root_i);
        i += 1;
    }
    ct_zeroize(&mut sk_val);
    tl.finalize(0x1F);
    tl.squeeze(fors_pk_out);
}

/// FIPS 205 Algorithm 17: fors_pkFromSig.
fn fors_pk_from_sig(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8; N],
    tree_addr: u64,
    keypair: u32,
    fors_pk_out: &mut [u8; N],
) {
    let mut indices = [0u32; K];
    fors_extract_indices(md, &mut indices);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(0);
    tree_adrs.set_tree(tree_addr);
    tree_adrs.set_type_and_clear(ADRS_FORS_TREE);
    tree_adrs.set_keypair(keypair);

    let mut roots_adrs = Adrs::new();
    roots_adrs.set_layer(0);
    roots_adrs.set_tree(tree_addr);
    roots_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    roots_adrs.set_keypair(keypair);

    let mut tl = Sponge::shake256();
    tl.absorb(pk_seed);
    tl.absorb(&roots_adrs.0);

    let stride = (1 + A) * N;
    let mut sk_val = [0u8; N];
    let mut node = [0u8; N];
    let mut sib = [0u8; N];
    let mut i = 0usize;
    while i < K {
        let base = i * stride;
        copy_bytes(&mut sk_val, &sig_fors[base..base + N]);
        let idx = indices[i];
        let mut global_idx = ((i as u32) << A) + idx;
        tree_adrs.set_tree_height(0);
        tree_adrs.set_tree_index(global_idx);
        f_hash(pk_seed, &tree_adrs, &sk_val, &mut node);

        let auth = &sig_fors[base + N..base + stride];
        let mut j = 0usize;
        while j < A {
            copy_bytes(&mut sib, &auth[j * N..(j + 1) * N]);
            global_idx >>= 1;
            tree_adrs.set_tree_height((j + 1) as u32);
            tree_adrs.set_tree_index(global_idx);
            let cur = node;
            if ((idx >> j) & 1) == 0 {
                h_hash(pk_seed, &tree_adrs, &cur, &sib, &mut node);
            } else {
                h_hash(pk_seed, &tree_adrs, &sib, &cur, &mut node);
            }
            j += 1;
        }
        tl.absorb(&node);
        i += 1;
    }
    tl.finalize(0x1F);
    tl.squeeze(fors_pk_out);
}

// ---------------------------------------------------------------------------
// Hypertree (FIPS 205 §7, d = 8 layers)
// ---------------------------------------------------------------------------

fn ht_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    sig_ht_out: &mut [u8],
) {
    let layer_stride = (LEN + HP) * N;
    let mut cur_msg = *msg;
    let mut root = [0u8; N];

    let mut layer = 0u32;
    while layer < D as u32 {
        let base = (layer as usize) * layer_stride;
        let mut wots_adrs = Adrs::new();
        wots_adrs.set_layer(layer);
        wots_adrs.set_tree(idx_tree);
        wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        wots_adrs.set_keypair(idx_leaf);

        wots_sign(
            &cur_msg,
            sk_seed,
            pk_seed,
            &wots_adrs,
            &mut sig_ht_out[base..base + LEN * N],
        );

        xmss_treehash(
            sk_seed,
            pk_seed,
            layer,
            idx_tree,
            Some(idx_leaf),
            &mut root,
            Some(&mut sig_ht_out[base + LEN * N..base + layer_stride]),
        );

        cur_msg = root;
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
        layer += 1;
    }
}

fn ht_verify(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    let layer_stride = (LEN + HP) * N;
    let mut node = *msg;
    let mut next = [0u8; N];
    let mut layer = 0u32;
    while layer < D as u32 {
        let base = (layer as usize) * layer_stride;
        xmss_pk_from_sig(
            idx_leaf,
            &sig_ht[base..base + layer_stride],
            &node,
            pk_seed,
            layer,
            idx_tree,
            &mut next,
        );
        node = next;
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
        layer += 1;
    }
    ct_eq(&node, pk_root) == 1
}

// ---------------------------------------------------------------------------
// FIPS 205 SLH-DSA-SHAKE-256s Public API
// ---------------------------------------------------------------------------

/// FIPS 205 Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
pub fn keygen_internal(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    pk: &mut [u8; PK_BYTES],
    sk: &mut [u8; SK_BYTES],
) {
    let mut pk_root = [0u8; N];
    xmss_treehash(sk_seed, pk_seed, (D - 1) as u32, 0, None, &mut pk_root, None);

    copy_bytes(&mut pk[0..N], pk_seed);
    copy_bytes(&mut pk[N..2 * N], &pk_root);

    copy_bytes(&mut sk[0..N], sk_seed);
    copy_bytes(&mut sk[N..2 * N], sk_prf);
    copy_bytes(&mut sk[2 * N..3 * N], pk_seed);
    copy_bytes(&mut sk[3 * N..4 * N], &pk_root);
}

fn sign_core(
    sk: &[u8; SK_BYTES],
    ctx: Option<&[u8]>,
    msg: &[u8],
    addrnd: Option<&[u8; N]>,
    sig: &mut [u8; SIG_BYTES],
) -> bool {
    if let Some(c) = ctx {
        if c.len() > 255 {
            return false;
        }
    }
    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    copy_bytes(&mut sk_seed, &sk[0..N]);
    copy_bytes(&mut sk_prf, &sk[N..2 * N]);
    copy_bytes(&mut pk_seed, &sk[2 * N..3 * N]);
    copy_bytes(&mut pk_root, &sk[3 * N..4 * N]);

    let opt_rand = match addrnd {
        Some(r) => *r,
        None => pk_seed,
    };

    // R = PRF_msg(SK.prf, opt_rand, M')
    let mut r_rand = [0u8; N];
    prf_msg_pure(&sk_prf, &opt_rand, ctx, msg, &mut r_rand);
    copy_bytes(&mut sig[0..N], &r_rand);

    // digest = H_msg(R, PK.seed, PK.root, M')
    let mut digest = [0u8; M_BYTES];
    h_msg_pure(&r_rand, &pk_seed, &pk_root, ctx, msg, &mut digest);

    let md = &digest[0..39];
    // 56-bit big-endian idx_tree from digest[39..46]
    let idx_tree = u64::from_be_bytes([
        0, digest[39], digest[40], digest[41], digest[42], digest[43], digest[44], digest[45],
    ]);
    let idx_leaf = digest[46] as u32;

    let fors_bytes = K * (1 + A) * N;
    let mut fors_pk = [0u8; N];
    fors_sign_and_pk(
        md,
        &sk_seed,
        &pk_seed,
        idx_tree,
        idx_leaf,
        &mut sig[N..N + fors_bytes],
        &mut fors_pk,
    );

    ht_sign(
        &fors_pk,
        &sk_seed,
        &pk_seed,
        idx_tree,
        idx_leaf,
        &mut sig[N + fors_bytes..SIG_BYTES],
    );

    ct_zeroize(&mut sk_seed);
    ct_zeroize(&mut sk_prf);
    true
}

fn verify_core(pk: &[u8; PK_BYTES], ctx: Option<&[u8]>, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }
    if let Some(c) = ctx {
        if c.len() > 255 {
            return false;
        }
    }
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    copy_bytes(&mut pk_seed, &pk[0..N]);
    copy_bytes(&mut pk_root, &pk[N..2 * N]);

    let mut r_rand = [0u8; N];
    copy_bytes(&mut r_rand, &sig[0..N]);

    let mut digest = [0u8; M_BYTES];
    h_msg_pure(&r_rand, &pk_seed, &pk_root, ctx, msg, &mut digest);

    let md = &digest[0..39];
    let idx_tree = u64::from_be_bytes([
        0, digest[39], digest[40], digest[41], digest[42], digest[43], digest[44], digest[45],
    ]);
    let idx_leaf = digest[46] as u32;

    let fors_bytes = K * (1 + A) * N;
    let mut fors_pk = [0u8; N];
    fors_pk_from_sig(
        &sig[N..N + fors_bytes],
        md,
        &pk_seed,
        idx_tree,
        idx_leaf,
        &mut fors_pk,
    );

    ht_verify(
        &fors_pk,
        &sig[N + fors_bytes..SIG_BYTES],
        &pk_seed,
        idx_tree,
        idx_leaf,
        &pk_root,
    )
}

pub fn sign_internal(sk: &[u8; SK_BYTES], msg: &[u8], addrnd: Option<&[u8; N]>, sig: &mut [u8; SIG_BYTES]) -> bool {
    sign_core(sk, None, msg, addrnd, sig)
}

pub fn sign_pure(sk: &[u8; SK_BYTES], msg: &[u8], ctx: &[u8], addrnd: Option<&[u8; N]>, sig: &mut [u8; SIG_BYTES]) -> bool {
    sign_core(sk, Some(ctx), msg, addrnd, sig)
}

pub fn verify_internal(pk: &[u8; PK_BYTES], msg: &[u8], sig: &[u8]) -> bool {
    verify_core(pk, None, msg, sig)
}

pub fn verify_pure(pk: &[u8; PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    verify_core(pk, Some(ctx), msg, sig)
}

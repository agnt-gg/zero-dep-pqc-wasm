//! Stripping-Resistant Composite Hybrid Signatures (ML-DSA-87 + SLH-DSA-SHAKE-256s).
//!
//! Combines a structured-lattice signature (FIPS 204 ML-DSA-87) with a pure hash-based
//! signature (FIPS 205 SLH-DSA-SHAKE-256s) in a single domain-separated, public-key-bound
//! combiner so forgery requires breaking BOTH assumptions simultaneously.
//!
//! Security properties:
//! - Both components sign a 64-byte composite digest binding the domain label, BOTH
//!   public keys (`pk_mldsa || pk_slhdsa`), the application context, and the message:
//!   `m_comp = SHAKE256("APQ-HYBRID-SIG-v1" || pk_mldsa || pk_slhdsa || len(ctx) || ctx || msg, 64)`.
//! - Each component uses a distinct FIPS 204/205 context string (`"APQ-HYBRID-SIG-v1-MLDSA"`
//!   and `"APQ-HYBRID-SIG-v1-SLHDSA"`), preventing cross-protocol signature reuse and
//!   component-stripping attacks (Bindel–Herath–McKague–Stebila / IETF Composite ML-DSA).
//! - ML-DSA-87 signing uses `sign_pure_verified` (verify-after-sign fault-injection check).
//! - Contains zero `unsafe`.

use crate::ct::{copy_bytes, ct_zeroize};
use crate::keccak::Sponge;
use crate::mldsa87;
use crate::slhdsa256s;

pub const PK_BYTES: usize = mldsa87::PK_BYTES + slhdsa256s::PK_BYTES; // 2_656
pub const SK_BYTES: usize = mldsa87::SK_BYTES + slhdsa256s::SK_BYTES; // 5_024
pub const SIG_BYTES: usize = mldsa87::SIG_BYTES + slhdsa256s::SIG_BYTES; // 34_419
pub const SEED_BYTES: usize = 32 + 3 * slhdsa256s::N; // 128
pub const SIGN_RAND_BYTES: usize = 64; // 32 (ML-DSA rnd) + 32 (SLH-DSA opt_rand)

pub const DOMAIN_COMP: &[u8] = b"APQ-HYBRID-SIG-v1";
pub const CTX_MLDSA: &[u8] = b"APQ-HYBRID-SIG-v1-MLDSA";
pub const CTX_SLHDSA: &[u8] = b"APQ-HYBRID-SIG-v1-SLHDSA";

/// Compute the 64-byte public-key-bound composite message digest.
fn composite_digest(
    pk_mldsa: &[u8; mldsa87::PK_BYTES],
    pk_slhdsa: &[u8; slhdsa256s::PK_BYTES],
    ctx: &[u8],
    msg: &[u8],
    out: &mut [u8; 64],
) {
    let mut sp = Sponge::shake256();
    sp.absorb(DOMAIN_COMP);
    sp.absorb(pk_mldsa);
    sp.absorb(pk_slhdsa);
    sp.absorb_byte(ctx.len() as u8);
    sp.absorb(ctx);
    sp.absorb(msg);
    sp.finalize(0x1F);
    sp.squeeze(out);
}

/// Deterministic composite keygen from 128 bytes:
/// `mldsa_xi[32] || slh_sk_seed[32] || slh_sk_prf[32] || slh_pk_seed[32]`.
pub fn keygen_internal(
    seed128: &[u8; SEED_BYTES],
    pk_out: &mut [u8; PK_BYTES],
    sk_out: &mut [u8; SK_BYTES],
) {
    let mldsa_xi: &[u8; 32] = seed128[0..32].try_into().unwrap();
    let slh_sk_seed: &[u8; 32] = seed128[32..64].try_into().unwrap();
    let slh_sk_prf: &[u8; 32] = seed128[64..96].try_into().unwrap();
    let slh_pk_seed: &[u8; 32] = seed128[96..128].try_into().unwrap();

    let pk_m: &mut [u8; mldsa87::PK_BYTES] = (&mut pk_out[0..mldsa87::PK_BYTES]).try_into().unwrap();
    let sk_m: &mut [u8; mldsa87::SK_BYTES] = (&mut sk_out[0..mldsa87::SK_BYTES]).try_into().unwrap();
    mldsa87::keygen_internal(mldsa_xi, pk_m, sk_m);

    let pk_s: &mut [u8; slhdsa256s::PK_BYTES] =
        (&mut pk_out[mldsa87::PK_BYTES..PK_BYTES]).try_into().unwrap();
    let sk_s: &mut [u8; slhdsa256s::SK_BYTES] =
        (&mut sk_out[mldsa87::SK_BYTES..SK_BYTES]).try_into().unwrap();
    slhdsa256s::keygen_internal(slh_sk_seed, slh_sk_prf, slh_pk_seed, pk_s, sk_s);
}

/// Sign `(msg, ctx)` with both ML-DSA-87 (fault-verified against `pk`) and SLH-DSA-SHAKE-256s.
/// Requires `ctx.len() <= 255`. If `deterministic` is true, `rand64` is ignored and both
/// components run in deterministic mode; otherwise `rand64[0..32]` hedges ML-DSA-87 and
/// `rand64[32..64]` hedges SLH-DSA-SHAKE-256s.
pub fn sign(
    pk: &[u8; PK_BYTES],
    sk: &[u8; SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rand64: &[u8; SIGN_RAND_BYTES],
    deterministic: bool,
    sig_out: &mut [u8; SIG_BYTES],
) -> bool {
    if ctx.len() > 255 {
        ct_zeroize(sig_out);
        return false;
    }

    let pk_m: &[u8; mldsa87::PK_BYTES] = pk[0..mldsa87::PK_BYTES].try_into().unwrap();
    let pk_s: &[u8; slhdsa256s::PK_BYTES] = pk[mldsa87::PK_BYTES..PK_BYTES].try_into().unwrap();
    let sk_m: &[u8; mldsa87::SK_BYTES] = sk[0..mldsa87::SK_BYTES].try_into().unwrap();
    let sk_s: &[u8; slhdsa256s::SK_BYTES] = sk[mldsa87::SK_BYTES..SK_BYTES].try_into().unwrap();

    let mut m_comp = [0u8; 64];
    composite_digest(pk_m, pk_s, ctx, msg, &mut m_comp);

    let mut m_rnd = [0u8; 32];
    if !deterministic {
        copy_bytes(&mut m_rnd, &rand64[0..32]);
    }
    let sig_m: &mut [u8; mldsa87::SIG_BYTES] =
        (&mut sig_out[0..mldsa87::SIG_BYTES]).try_into().unwrap();
    let ok_m = mldsa87::sign_pure_verified(pk_m, sk_m, &m_comp, CTX_MLDSA, &m_rnd, sig_m);
    ct_zeroize(&mut m_rnd);
    if !ok_m {
        ct_zeroize(&mut m_comp);
        ct_zeroize(sig_out);
        return false;
    }

    let slh_opt: Option<&[u8; 32]> = if deterministic {
        None
    } else {
        Some(rand64[32..64].try_into().unwrap())
    };
    let sig_s: &mut [u8; slhdsa256s::SIG_BYTES] =
        (&mut sig_out[mldsa87::SIG_BYTES..SIG_BYTES]).try_into().unwrap();
    let ok_s = slhdsa256s::sign_pure(sk_s, &m_comp, CTX_SLHDSA, slh_opt, sig_s);
    ct_zeroize(&mut m_comp);
    if !ok_s {
        ct_zeroize(sig_out);
        return false;
    }
    true
}

/// Verify a composite ML-DSA-87 + SLH-DSA-SHAKE-256s signature.
/// Returns `true` iff BOTH component signatures verify over the public-key-bound digest.
pub fn verify(pk: &[u8; PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255 || sig.len() != SIG_BYTES {
        return false;
    }
    let pk_m: &[u8; mldsa87::PK_BYTES] = pk[0..mldsa87::PK_BYTES].try_into().unwrap();
    let pk_s: &[u8; slhdsa256s::PK_BYTES] = pk[mldsa87::PK_BYTES..PK_BYTES].try_into().unwrap();

    let mut m_comp = [0u8; 64];
    composite_digest(pk_m, pk_s, ctx, msg, &mut m_comp);

    let sig_m = &sig[0..mldsa87::SIG_BYTES];
    let sig_s = &sig[mldsa87::SIG_BYTES..SIG_BYTES];

    let ok_m = mldsa87::verify_pure(pk_m, &m_comp, CTX_MLDSA, sig_m);
    let ok_s = slhdsa256s::verify_pure(pk_s, &m_comp, CTX_SLHDSA, sig_s);
    ok_m && ok_s
}

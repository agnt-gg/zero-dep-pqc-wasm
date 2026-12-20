#!/usr/bin/env python3
"""
Targeted Security-Guard Mutation Auditor for `pqc_core`.

Mutates 10 critical cryptographic security checks one at a time in a temporary
copy of the crate (leaving the working tree untouched) and runs the targeted
test suite to prove a 100.0% mutant kill rate.

Usage:
  python3 verify/mutation_audit.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M01_mlkem_validate_ek_modulus",
        "src/mlkem1024.rs",
        "bad |= crate::ct::ct_ult_u32(c0, Q as u32) ^ 1;",
        "bad |= 0;",
        ["redteam_01_kyberslash_non_canonical_modulus_rejected"],
    ),
    (
        "M02_hqc_ct_eq_u_padding_bits",
        "src/hqc256.rs",
        "let eq_u = ct_eq(u_in_bytes, &u_prime_bytes);",
        "let eq_u = ct_eq(&u_in_bytes[..VEC_N_SIZE_BYTES - 1], &u_prime_bytes[..VEC_N_SIZE_BYTES - 1]);",
        ["redteam_02_hqc256_every_padding_bit_triggers_fo_implicit_reject"],
    ),
    (
        "M03_apqw_v2_cmt4_tag_check",
        "src/envelope.rs",
        "    compute_cmt4_tag(\n        commit_key.as_array(),\n        &header,\n        kem_ct,\n        aad,\n        aead_ct,\n        &gcm_tag,\n        expected_commit.as_mut_array(),\n    );\n    let commit_ok = declassify_u8(ct_eq(expected_commit.as_slice(), &got_commit));",
        "    compute_cmt4_tag(\n        commit_key.as_array(),\n        &header,\n        kem_ct,\n        aad,\n        aead_ct,\n        &gcm_tag,\n        expected_commit.as_mut_array(),\n    );\n    let commit_ok = 1u8;",
        ["test_apqw_v2_cmt4_roundtrip_tamper_and_version_pinning"],
    ),
    (
        "M04_frodokem_fo_implicit_reject",
        "src/frodokem1344.rs",
        "let eq = ct_eq_u16_pair(&bp, &bbp, &c, &cc);",
        "let eq = 1u8;",
        ["redteam_08_frodokem1344_fo_implicit_rejection_on_tamper"],
    ),
    (
        "M05_hybrid_sig_requires_both",
        "src/hybrid_sig.rs",
        "let ok_m = mldsa87::verify_pure(pk_m, &m_comp, CTX_MLDSA, sig_m);\n    let ok_s = slhdsa256s::verify_pure(pk_s, &m_comp, CTX_SLHDSA, sig_s);",
        "let ok_m = true;\n    let ok_s = slhdsa256s::verify_pure(pk_s, &m_comp, CTX_SLHDSA, sig_s);",
        ["redteam_05_composite_signature_stripping_and_key_substitution_rejected"],
    ),
    (
        "M06_x25519_all_zero_check",
        "src/x25519.rs",
        "crate::ct::declassify_u8(crate::ct::ct_eq(ss, &zeros))",
        "0u8",
        ["redteam_06_x25519_all_small_subgroup_points_rejected"],
    ),
    (
        "M07_apqs_stream_aad_final_bit",
        "src/envelope.rs",
        "iv[11] = if is_final { 1 } else { 0 };\n        iv\n    }\n\n    #[inline]\n    fn chunk_aad(&self, is_final: bool) -> [u8; 37] {\n        let mut aad = [0u8; 37];\n        copy_bytes(&mut aad[0..32], &self.stream_aad_hash);\n        let ctr = self.counter.to_be_bytes();\n        aad[32] = ctr[0];\n        aad[33] = ctr[1];\n        aad[34] = ctr[2];\n        aad[35] = ctr[3];\n        aad[36] = if is_final { 1 } else { 0 };",
        "iv[11] = 0;\n        iv\n    }\n\n    #[inline]\n    fn chunk_aad(&self, _is_final: bool) -> [u8; 37] {\n        let mut aad = [0u8; 37];\n        copy_bytes(&mut aad[0..32], &self.stream_aad_hash);\n        let ctr = self.counter.to_be_bytes();\n        aad[32] = ctr[0];\n        aad[33] = ctr[1];\n        aad[34] = ctr[2];\n        aad[35] = ctr[3];\n        aad[36] = 0;",
        ["redteam_07_apqs_stream_truncation_reorder_and_final_bit_forgery"],
    ),
    (
        "M08_drbg_min_entropy_32b",
        "src/keccak.rs",
        "if entropy.len() < Self::MIN_ENTROPY_BYTES {",
        "if entropy.len() < 1 {",
        ["test_drbg_min_entropy_and_gcm_length_checks"],
    ),
    (
        "M09_ffi_overlap_guard",
        "src/ffi.rs",
        "if !out_disjoint(out_ptr, 32, &[(sk_ptr, 32), (pk_ptr, 32)]) {",
        "if false && !out_disjoint(out_ptr, 32, &[(sk_ptr, 32), (pk_ptr, 32)]) {",
        ["redteam_10_hostile_ffi_caller_torture"],
    ),
    (
        "M10_rigidity_hqc_pillar",
        "src/rigidity.rs",
        "if check_hqc256_rigidity() {\n        mask |= 0x80;\n    }",
        "if check_hqc256_rigidity() {\n        mask |= 0x00;\n    }",
        ["test_rigidity_all_eight_pillars"],
    ),
]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pqc_mut_") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(ROOT / "src", work / "src")
        shutil.copy2(ROOT / "Cargo.toml", work / "Cargo.toml")
        shutil.copy2(ROOT / "Cargo.lock", work / "Cargo.lock")

        mut_env = os.environ.copy()
        mut_env["CARGO_PROFILE_RELEASE_LTO"] = "off"
        mut_env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "16"

        base = subprocess.run(
            ["cargo", "test", "--release", "--lib", "--locked", "test_rigidity_all_eight_pillars"],
            cwd=work,
            env=mut_env,
            capture_output=True,
            text=True,
        )
        if base.returncode != 0:
            print("FAIL: baseline build failed:\n", base.stderr, file=sys.stderr)
            return 1

        killed = 0
        survived = []
        skipped = []
        for name, rel_path, needle, repl, tests in MUTANTS:
            fpath = work / rel_path
            orig = fpath.read_text(encoding="utf-8")
            norm = orig.replace("\r\n", "\n")
            if needle not in norm:
                skipped.append((name, rel_path, "pattern not found"))
                continue
            mutated = norm.replace(needle, repl, 1)
            fpath.write_text(mutated, encoding="utf-8")
            try:
                cmd = ["cargo", "test", "--release", "--lib", "--locked", tests[0]]
                res = subprocess.run(cmd, cwd=work, env=mut_env, capture_output=True, text=True)
                if res.returncode != 0:
                    killed += 1
                    print(f"  KILLED   {name}", flush=True)
                else:
                    survived.append(name)
                    print(f"  SURVIVED {name}  <-- FAILURE!", flush=True)
            finally:
                fpath.write_text(orig, encoding="utf-8")

        if skipped:
            print(f"FAIL: {len(skipped)} mutant patterns did not match: {skipped}", file=sys.stderr)
            return 1
        if survived:
            print(f"FAIL: {len(survived)}/{len(MUTANTS)} mutants survived: {survived}", file=sys.stderr)
            return 1
        print(f"PASS mutation_audit: {killed}/{len(MUTANTS)} security-guard mutants killed (100.0% kill rate).")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

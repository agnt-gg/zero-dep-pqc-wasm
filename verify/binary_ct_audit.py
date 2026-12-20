#!/usr/bin/env python3
"""
Post-LLVM Static Binary Constant-Time Disassembly Auditor for `libpqc_core.a`.

Disassembles every secret-handling symbol in the compiled x86_64/aarch64 ELF archive
via `objdump -d` and statically asserts:
  1. ZERO hardware integer division instructions (`div`, `idiv`, `divq`, `divl`,
     `sdiv`, `udiv`) across all cryptographic primitives (defeats KyberSlash at
     the post-LLVM machine-code level).
  2. ZERO x87/SSE/NEON floating-point arithmetic instructions (`fld`, `fstp`,
     `addss`, `addsd`, `mulss`, `mulsd`, `divss`, `divsd`, `fadd`, `fmul`, `fdiv`).
  3. Reports exact instruction & audited-function counts as a CI gate.

Usage:
  python3 verify/binary_ct_audit.py target-simd/release/libpqc_core.a
"""

import re
import subprocess
import sys

# Secret-handling module substrings (mangled Rust symbols contain module names).
AUDITED_MODULES = (
    "mlkem1024",
    "frodokem1344",
    "hqc256",
    "x25519",
    "aes_gcm",
    "mldsa87",
    "slhdsa256s",
    "hybrid_sig",
    "envelope",
    "keccak",
    "simd",
    "ct",
    "secret",
)

# Strictly forbidden post-LLVM instructions in constant-time cryptographic kernels.
FORBIDDEN_DIV = re.compile(
    r"^\s*(?:div|divb|divw|divl|divq|idiv|idivb|idivw|idivl|idivq|sdiv|udiv)\b"
)
FORBIDDEN_FP = re.compile(
    r"^\s*(?:fld|fst|fstp|fadd|fsub|fmul|fdiv|addss|addsd|subss|subsd|mulss|mulsd|divss|divsd|sqrtss|sqrtsd|faddp|fmulp|fdivp)\b"
)
FUNC_HDR = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
INSN_LINE = re.compile(r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+)+([a-zA-Z0-9_.]+.*)")
INSN_LINE_ARM = re.compile(r"^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]{8}\s+([a-zA-Z0-9_.]+.*)")


def is_audited_symbol(sym: str) -> bool:
    if "core3fmt" in sym or "panicking" in sym or "rigidity" in sym:
        return False
    if sym.startswith("wasm_") or sym.startswith("pqc_"):
        return True
    if "pqc_core" not in sym:
        return False
    return any(mod in sym for mod in AUDITED_MODULES)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path/to/libpqc_core.a>", file=sys.stderr)
        return 2

    archive = sys.argv[1]
    proc = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", archive],
        capture_output=True,
        text=True,
        check=True,
    )

    cur_fn = None
    cur_audited = False
    audited_fns = 0
    audited_insns = 0
    violations = []

    for line in proc.stdout.splitlines():
        m_fn = FUNC_HDR.match(line)
        if m_fn:
            cur_fn = m_fn.group(1)
            cur_audited = is_audited_symbol(cur_fn)
            if cur_audited:
                audited_fns += 1
            continue

        if not cur_audited:
            continue

        # Parse mnemonic after address:
        m = re.match(r"^\s*[0-9a-fA-F]+:\s+(.+)$", line)
        if not m:
            continue
        insn = m.group(1).strip()
        if not insn or insn.startswith("...") or insn.startswith(".word"):
            continue
        audited_insns += 1

        if FORBIDDEN_DIV.match(insn):
            violations.append(("DIV", cur_fn, insn))
        elif FORBIDDEN_FP.match(insn):
            violations.append(("FP", cur_fn, insn))

    if audited_fns == 0:
        print(f"FAIL: 0 audited symbols found in {archive}", file=sys.stderr)
        return 1

    if violations:
        print(f"FAIL: {len(violations)} forbidden post-LLVM instructions in {archive}:", file=sys.stderr)
        for kind, fn, insn in violations[:20]:
            print(f"  [{kind}] {fn}: {insn}", file=sys.stderr)
        return 1

    print(
        f"PASS binary_ct_audit ({archive}): "
        f"scanned {audited_fns} secret-handling functions ({audited_insns} machine instructions): "
        f"divOps=0, fpOps=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

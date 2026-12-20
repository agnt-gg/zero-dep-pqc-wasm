#!/usr/bin/env node
/**
 * Reproducible WebAssembly Benchmark Suite (Portable + SIMD128) for pqc_core v1.3.0.
 * Measures median latency (ms) and throughput (MB/s for AES-256-GCM 64 KB) directly against
 * dist/pqc_core.wasm and dist/pqc_core_simd128.wasm under Node.js.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');

function median(arr) {
  const s = arr.slice().sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

function bench(warmup, iters, fn) {
  for (let i = 0; i < warmup; i++) fn();
  const times = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    times.push(performance.now() - t0);
  }
  return median(times);
}

function benchVariant(label, wasmFile) {
  const bytes = fs.readFileSync(wasmFile);
  const mod = new WebAssembly.Module(bytes);
  const inst = new WebAssembly.Instance(mod, {});
  const exp = inst.exports;
  const mem = exp.memory;
  const base = exp.wasm_arena_ptr();

  const makeArena = () => {
    let off = 0;
    const alloc = (n) => { const p = base + off; off = (off + n + 7) & ~7; return p; };
    const write = (arr) => { const p = alloc(arr.length); new Uint8Array(mem.buffer, p, arr.length).set(arr); return p; };
    return { alloc, write };
  };

  const results = { variant: label, wasmKB: +(bytes.length / 1024).toFixed(1) };

  // ML-KEM-1024
  {
    const a = makeArena();
    const dp = a.write(new Uint8Array(32).fill(1));
    const zp = a.write(new Uint8Array(32).fill(2));
    const mp = a.write(new Uint8Array(32).fill(3));
    const ekp = a.alloc(1568), dkp = a.alloc(3168), ctp = a.alloc(1568), ssp = a.alloc(32);
    results.mlkemKeygenMs = +bench(50, 300, () => exp.wasm_mlkem1024_keygen_internal(dp, zp, ekp, dkp)).toFixed(3);
    results.mlkemEncapsMs = +bench(50, 300, () => exp.wasm_mlkem1024_encaps_internal(ekp, mp, ctp, ssp)).toFixed(3);
    results.mlkemDecapsMs = +bench(50, 300, () => exp.wasm_mlkem1024_decaps(ctp, dkp, ssp)).toFixed(3);
  }

  // FrodoKEM-1344
  {
    const a = makeArena();
    const kgp = a.write(new Uint8Array(112).fill(4));
    const encp = a.write(new Uint8Array(96).fill(5));
    const pkp = a.alloc(21520), skp = a.alloc(43088), ctp = a.alloc(21696), ssp = a.alloc(32);
    results.frodoKeygenMs = +bench(5, 30, () => exp.wasm_frodokem1344_keygen_internal(kgp, pkp, skp)).toFixed(2);
    results.frodoEncapsMs = +bench(5, 30, () => exp.wasm_frodokem1344_encaps_internal(pkp, encp, ctp, ssp)).toFixed(2);
    results.frodoDecapsMs = +bench(5, 30, () => exp.wasm_frodokem1344_decaps(ctp, skp, ssp)).toFixed(2);
  }

  // Suite 3 (Triple-Hybrid) APQW v1 & v2 CMT-4 (64-byte payload)
  {
    const a = makeArena();
    const sp = a.write(new Uint8Array(208).fill(6));
    const pkp = a.alloc(23120), skp = a.alloc(46320);
    exp.wasm_triple_keygen_internal(sp, pkp, skp);
    const mp = a.write(new Uint8Array(64).fill(7));
    const rp = a.write(new Uint8Array(64).fill(8));
    const envCap = 8 + 23296 + 64 + 16 + 32;
    const envp = a.alloc(envCap), env2p = a.alloc(envCap), outp = a.alloc(64);
    let len1 = 0, len2 = 0;
    results.suite3SealMs = +bench(5, 25, () => { len1 = exp.wasm_vault_seal(3, pkp, 23120, mp, 64, 0, 0, rp, envp, envCap); }).toFixed(2);
    results.suite3OpenMs = +bench(5, 25, () => { exp.wasm_vault_open(3, skp, 46320, envp, len1, 0, 0, outp, 64); }).toFixed(2);
    results.suite3V2SealMs = +bench(5, 25, () => { len2 = exp.wasm_vault_seal_v2(3, pkp, 23120, mp, 64, 0, 0, rp, env2p, envCap); }).toFixed(2);
    results.suite3V2OpenMs = +bench(5, 25, () => { exp.wasm_vault_open_v2(3, skp, 46320, env2p, len2, 0, 0, outp, 64); }).toFixed(2);
  }

  // HQC-5 (NIST Round 4 v5.1.0 Code-Based KEM)
  {
    const a = makeArena();
    const kgp = a.write(new Uint8Array(32).fill(17));
    const encp = a.write(new Uint8Array(48).fill(18));
    const pkp = a.alloc(7237), skp = a.alloc(32), ctp = a.alloc(14421), ssp = a.alloc(32);
    results.hqcKeygenMs = +bench(3, 15, () => exp.wasm_hqc256_keygen_internal(kgp, pkp, skp)).toFixed(2);
    results.hqcEncapsMs = +bench(3, 15, () => exp.wasm_hqc256_encaps_internal(pkp, encp, ctp, ssp)).toFixed(2);
    results.hqcDecapsMs = +bench(3, 15, () => exp.wasm_hqc256_decaps(ctp, skp, ssp)).toFixed(2);
  }

  // Suite 5 (Four-Family Quad-Hybrid) APQW v2 CMT-4 (64-byte payload)
  {
    const a = makeArena();
    const sp = a.write(new Uint8Array(240).fill(19));
    const pkp = a.alloc(30357), skp = a.alloc(46352);
    exp.wasm_quad_keygen_internal(sp, pkp, skp);
    const mp = a.write(new Uint8Array(64).fill(20));
    const rp = a.write(new Uint8Array(64).fill(21));
    const envCap = 8 + 37717 + 64 + 16 + 32;
    const envp = a.alloc(envCap), outp = a.alloc(64);
    let len = 0;
    results.suite5V2SealMs = +bench(2, 10, () => { len = exp.wasm_vault_seal_v2(5, pkp, 30357, mp, 64, 0, 0, rp, envp, envCap); }).toFixed(2);
    results.suite5V2OpenMs = +bench(2, 10, () => { exp.wasm_vault_open_v2(5, skp, 46352, envp, len, 0, 0, outp, 64); }).toFixed(2);
  }

  // X25519
  {
    const a = makeArena();
    const skp = a.write(new Uint8Array(32).fill(9));
    const basep = a.write(new Uint8Array([9, ...new Array(31).fill(0)]));
    const outp = a.alloc(32);
    results.x25519Ms = +bench(50, 300, () => exp.wasm_x25519_scalarmult(skp, basep, outp)).toFixed(3);
  }

  // ML-DSA-87
  {
    const a = makeArena();
    const sp = a.write(new Uint8Array(32).fill(10));
    const mp = a.write(new Uint8Array(64).fill(11));
    const rp = a.write(new Uint8Array(32));
    const pkp = a.alloc(2592), skp = a.alloc(4896), sigp = a.alloc(4627);
    results.mldsaKeygenMs = +bench(20, 100, () => exp.wasm_mldsa87_keygen_internal(sp, pkp, skp)).toFixed(3);
    results.mldsaSignMs = +bench(20, 100, () => exp.wasm_mldsa87_sign_internal(skp, mp, 64, rp, 0, sigp)).toFixed(3);
    results.mldsaVerifyMs = +bench(20, 100, () => exp.wasm_mldsa87_verify_internal(pkp, mp, 64, sigp, 4627, 0)).toFixed(3);
  }

  // Composite Hybrid Signatures (ML-DSA-87 + SLH-DSA-SHAKE-256s)
  {
    const a = makeArena();
    const sp = a.write(new Uint8Array(128).fill(12));
    const mp = a.write(new Uint8Array(64).fill(13));
    const rp = a.write(new Uint8Array(64).fill(14));
    const pkp = a.alloc(2656), skp = a.alloc(5024), sigp = a.alloc(34419);
    results.hybridSigKeygenMs = +bench(1, 5, () => exp.wasm_hybrid_sig_keygen_internal(sp, pkp, skp)).toFixed(1);
    results.hybridSigSignMs = +bench(1, 3, () => exp.wasm_hybrid_sig_sign(pkp, skp, mp, 64, 0, 0, rp, 1, sigp)).toFixed(1);
    results.hybridSigVerifyMs = +bench(2, 15, () => exp.wasm_hybrid_sig_verify(pkp, mp, 64, 0, 0, sigp, 34419)).toFixed(2);
  }

  // AES-256-GCM 64 KB
  {
    const a = makeArena();
    const sz = 65536;
    const kp = a.write(new Uint8Array(32).fill(15));
    const ivp = a.write(new Uint8Array(12).fill(16));
    const ptp = a.alloc(sz), ctp = a.alloc(sz), tagp = a.alloc(16);
    const ms = bench(5, 30, () => exp.wasm_aes256_gcm_encrypt(kp, ivp, 0, 0, ptp, sz, ctp, tagp));
    results.aes64kMs = +ms.toFixed(2);
    results.aesMBs = +((sz / (1024 * 1024)) / (ms / 1000)).toFixed(1);
  }

  exp.wasm_wipe_arena();
  return results;
}

const cpu = os.cpus()[0]?.model || 'unknown';
const portable = benchVariant('portable', path.join(root, 'dist/pqc_core.wasm'));
const simd128 = benchVariant('simd128', path.join(root, 'dist/pqc_core_simd128.wasm'));
console.log(JSON.stringify({ cpu, node: process.version, portable, simd128 }, null, 2));

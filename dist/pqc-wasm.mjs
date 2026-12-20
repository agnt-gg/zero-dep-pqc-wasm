/**
 * Zero-dependency JS/Browser/Node loader for `pqc_core.wasm`.
 *
 * - ZERO third-party imports
 * - ZERO Web Crypto cipher/hash APIs or platform crypto libraries
 * - `WebAssembly.Module.imports(mod).length === 0` (hermetic freestanding WASM)
 * - Uses `globalThis.crypto.getRandomValues` ONLY to seed the WASM Keccak-duplex Sponge DRBG
 * - Automatically volatile-wipes the WASM IO arena after every secret-handling call
 */

export const PARAMS = Object.freeze({
  mlkem1024: { ekBytes: 1568, dkBytes: 3168, ctBytes: 1568, ssBytes: 32 },
  hybrid: { pkBytes: 1600, skBytes: 3232, ctBytes: 1600, ssBytes: 32 },
  frodokem1344: { pkBytes: 21520, skBytes: 43088, ctBytes: 21696, ssBytes: 32, keygenRandBytes: 112, encapsRandBytes: 96 },
  triple: { pkBytes: 23120, skBytes: 46320, ctBytes: 23296, seedBytes: 208 },
  hqc256: { pkBytes: 7237, skBytes: 32, ctBytes: 14421, ssBytes: 32, keygenRandBytes: 32, encapsRandBytes: 48 },
  quad: { pkBytes: 30357, skBytes: 46352, ctBytes: 37717, seedBytes: 240 },
  mldsa87: { pkBytes: 2592, skBytes: 4896, sigBytes: 4627 },
  slhdsa256s: { pkBytes: 64, skBytes: 128, sigBytes: 29792 },
  hybridSig: { pkBytes: 2656, skBytes: 5024, sigBytes: 34419, seedBytes: 128, randBytes: 64 },
  suite: {
    PURE_MLKEM1024: 1,
    HYBRID_X25519_MLKEM1024: 2,
    TRIPLE_HYBRID: 3,
    PURE_FRODOKEM1344: 4,
    QUAD_HYBRID: 5,
    PURE_HQC256: 6,
  },
  stream: { pureHeaderBytes: 1608, hybridHeaderBytes: 1640, tripleHeaderBytes: 23336, frodoHeaderBytes: 21736, quadHeaderBytes: 37757, hqcHeaderBytes: 14461, tagBytes: 16 },
  maxKeySlots: 8,
});

/** Return `{ pkBytes, skBytes, ctBytes }` for a suite ID. */
export function suiteParams(suite) {
  switch (suite) {
    case PARAMS.suite.PURE_MLKEM1024:
      return { pkBytes: PARAMS.mlkem1024.ekBytes, skBytes: PARAMS.mlkem1024.dkBytes, ctBytes: PARAMS.mlkem1024.ctBytes };
    case PARAMS.suite.HYBRID_X25519_MLKEM1024:
      return { pkBytes: PARAMS.hybrid.pkBytes, skBytes: PARAMS.hybrid.skBytes, ctBytes: PARAMS.hybrid.ctBytes };
    case PARAMS.suite.TRIPLE_HYBRID:
      return { pkBytes: PARAMS.triple.pkBytes, skBytes: PARAMS.triple.skBytes, ctBytes: PARAMS.triple.ctBytes };
    case PARAMS.suite.PURE_FRODOKEM1344:
      return { pkBytes: PARAMS.frodokem1344.pkBytes, skBytes: PARAMS.frodokem1344.skBytes, ctBytes: PARAMS.frodokem1344.ctBytes };
    case PARAMS.suite.QUAD_HYBRID:
      return { pkBytes: PARAMS.quad.pkBytes, skBytes: PARAMS.quad.skBytes, ctBytes: PARAMS.quad.ctBytes };
    case PARAMS.suite.PURE_HQC256:
      return { pkBytes: PARAMS.hqc256.pkBytes, skBytes: PARAMS.hqc256.skBytes, ctBytes: PARAMS.hqc256.ctBytes };
    default:
      throw new Error(`Unknown APQW/APQS suite ${suite}`);
  }
}

/** Seed length consumed by `slotKeygenVault` for a suite ID. */
function slotSeedBytes(suite) {
  switch (suite) {
    case PARAMS.suite.PURE_MLKEM1024:
    case PARAMS.suite.HYBRID_X25519_MLKEM1024:
      return 96;
    case PARAMS.suite.TRIPLE_HYBRID:
      return PARAMS.triple.seedBytes;
    case PARAMS.suite.PURE_FRODOKEM1344:
      return PARAMS.frodokem1344.keygenRandBytes;
    case PARAMS.suite.QUAD_HYBRID:
      return PARAMS.quad.seedBytes;
    case PARAMS.suite.PURE_HQC256:
      return PARAMS.hqc256.keygenRandBytes;
    default:
      throw new Error(`Unknown APQW/APQS suite ${suite}`);
  }
}

function streamHeaderBytes(suite) {
  switch (suite) {
    case PARAMS.suite.PURE_MLKEM1024:
      return PARAMS.stream.pureHeaderBytes;
    case PARAMS.suite.HYBRID_X25519_MLKEM1024:
      return PARAMS.stream.hybridHeaderBytes;
    case PARAMS.suite.TRIPLE_HYBRID:
      return PARAMS.stream.tripleHeaderBytes;
    case PARAMS.suite.PURE_FRODOKEM1344:
      return PARAMS.stream.frodoHeaderBytes;
    case PARAMS.suite.QUAD_HYBRID:
      return PARAMS.stream.quadHeaderBytes;
    case PARAMS.suite.PURE_HQC256:
      return PARAMS.stream.hqcHeaderBytes;
    default:
      throw new Error(`Unknown APQS suite ${suite}`);
  }
}

const SYM_DISPOSE = typeof Symbol !== 'undefined' && Symbol.dispose ? Symbol.dispose : Symbol('dispose');

/**
 * Explicit-lifetime secret byte wrapper supporting `using sk = ...` (`Symbol.dispose`)
 * and `.zeroize()` so callers can scrub JS-side secret copies deterministically.
 */
export class SecretBytes {
  #buf;
  #disposed = false;
  constructor(bytes) {
    this.#buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  }
  get length() {
    if (this.#disposed) throw new Error('SecretBytes already zeroized/disposed');
    return this.#buf.length;
  }
  get bytes() {
    if (this.#disposed) throw new Error('SecretBytes already zeroized/disposed');
    return this.#buf;
  }
  get disposed() {
    return this.#disposed;
  }
  zeroize() {
    if (!this.#disposed) {
      this.#buf.fill(0);
      this.#disposed = true;
    }
  }
  [SYM_DISPOSE]() {
    this.zeroize();
  }
}

const te = new TextEncoder();
const td = new TextDecoder();

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') return te.encode(input);
  return new Uint8Array(input);
}

function osEntropy(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function decodeBase64(b64) {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function encodeBase64(bytes) {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Instantiate the hermetic `pqc_core.wasm` binary from raw bytes or ArrayBuffer.
 */
export async function loadPqcWasm(wasmSource) {
  let wasmBytes;
  if (wasmSource instanceof Uint8Array) {
    wasmBytes = wasmSource;
  } else if (wasmSource instanceof ArrayBuffer) {
    wasmBytes = new Uint8Array(wasmSource);
  } else if (ArrayBuffer.isView(wasmSource)) {
    wasmBytes = new Uint8Array(wasmSource.buffer, wasmSource.byteOffset, wasmSource.byteLength);
  } else {
    const useSimd = Boolean(wasmSource && typeof wasmSource === 'object' && wasmSource.simd);
    const relFile = useSimd ? './pqc_core_simd128.wasm' : './pqc_core.wasm';
    const wasmUrl = new URL(relFile, import.meta.url);
    if (wasmUrl.protocol === 'file:' && typeof process !== 'undefined' && process.versions?.node) {
      const { readFile } = await import('node:fs/promises');
      wasmBytes = new Uint8Array(await readFile(wasmUrl));
    } else {
      const resp = await fetch(wasmUrl);
      if (!resp.ok) throw new Error(`Failed to fetch ${relFile}: HTTP ${resp.status}`);
      wasmBytes = new Uint8Array(await resp.arrayBuffer());
    }
  }
  const mod = await WebAssembly.compile(wasmBytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`Security invariant violated: WASM module has ${imports.length} host imports (expected 0)`);
  }
  const inst = await WebAssembly.instantiate(mod, {});
  const exp = inst.exports;
  const mem = exp.memory;
  const arenaBase = exp.wasm_arena_ptr();
  const arenaSize = exp.wasm_arena_size();

  function withArena(fn, { wipe = true } = {}) {
    let offset = 0;
    const alloc = (len) => {
      const aligned = (offset + 7) & ~7;
      if (aligned + len > arenaSize) throw new Error(`WASM IO arena exceeded (${aligned + len} > ${arenaSize})`);
      offset = aligned + len;
      return arenaBase + aligned;
    };
    const write = (bytes) => {
      const b = toBytes(bytes);
      const ptr = alloc(b.length);
      new Uint8Array(mem.buffer, ptr, b.length).set(b);
      return [ptr, b.length];
    };
    const read = (ptr, len) => new Uint8Array(mem.buffer, ptr, len).slice();
    try {
      return fn({ alloc, write, read });
    } finally {
      if (wipe) exp.wasm_wipe_arena();
    }
  }

  // Seed internal Keccak-duplex DRBG with 64 bytes of fresh OS entropy
  function reseedDrbg(personalization = 'APQW-v1-init') {
    const ent = osEntropy(64);
    const pers = toBytes(personalization);
    withArena(({ write }) => {
      const [ep, el] = write(ent);
      const [pp, pl] = write(pers);
      exp.wasm_drbg_reseed(ep, el, pp, pl);
    });
    ent.fill(0);
  }

  function randomBytes(len, extra = '') {
    const hedge = osEntropy(32);
    const extraBytes = toBytes(extra);
    const combined = new Uint8Array(hedge.length + extraBytes.length);
    combined.set(hedge, 0);
    combined.set(extraBytes, hedge.length);
    try {
      return withArena(({ alloc, write, read }) => {
        const [xp, xl] = write(combined);
        const outp = alloc(len);
        const rc = exp.wasm_drbg_generate(xp, xl, outp, len);
        if (rc !== 0) throw new Error('WASM DRBG not seeded');
        return read(outp, len);
      });
    } finally {
      hedge.fill(0);
      combined.fill(0);
    }
  }

  reseedDrbg();

  return {
    wasmBytesLength: wasmBytes.length,
    hostImportsCount: imports.length,
    memoryByteLength: () => mem.buffer.byteLength,
    wipeArena: () => exp.wasm_wipe_arena(),
    reseedDrbg,
    randomBytes,

    verifyParameterRigidity() {
      const mask = exp.wasm_verify_parameter_rigidity() >>> 0;
      return {
        ok: mask === 0xff,
        mask,
        hex: '0x' + mask.toString(16),
        pillars: {
          keccakLfsr: Boolean(mask & 0x01),
          bitslicedAesSbox: Boolean(mask & 0x02),
          curve25519RigidA: Boolean(mask & 0x04),
          mlkem1024NttZetas: Boolean(mask & 0x08),
          mldsa87NttZetas: Boolean(mask & 0x10),
          slhdsa256sHashOnly: Boolean(mask & 0x20),
          frodokem1344UnstructuredLwe: Boolean(mask & 0x40),
          hqc256CodeBased: Boolean(mask & 0x80),
        },
      };
    },

    sha3_256(data) {
      return withArena(({ alloc, write, read }) => {
        const [p, l] = write(data);
        const out = alloc(32);
        exp.wasm_sha3_256(p, l, out);
        return read(out, 32);
      });
    },

    sha3_512(data) {
      return withArena(({ alloc, write, read }) => {
        const [p, l] = write(data);
        const out = alloc(64);
        exp.wasm_sha3_512(p, l, out);
        return read(out, 64);
      });
    },

    shake256(data, outLen = 32) {
      return withArena(({ alloc, write, read }) => {
        const [p, l] = write(data);
        const out = alloc(outLen);
        exp.wasm_shake256(p, l, out, outLen);
        return read(out, outLen);
      });
    },

    kmac256(key, data, customization = '', outLen = 32) {
      return withArena(({ alloc, write, read }) => {
        const [kp, kl] = write(key);
        const [dp, dl] = write(data);
        const [cp, cl] = write(customization);
        const out = alloc(outLen);
        exp.wasm_kmac256(kp, kl, dp, dl, cp, cl, out, outLen);
        return read(out, outLen);
      });
    },

    aes256GcmEncrypt(key, iv, plaintext, aad = '') {
      const pt = toBytes(plaintext);
      return withArena(({ alloc, write, read }) => {
        const [kp] = write(key);
        const [ivp] = write(iv);
        const [aadp, aadl] = write(aad);
        const [ptp, ptl] = write(pt);
        const ctp = alloc(ptl);
        const tagp = alloc(16);
        const rc = exp.wasm_aes256_gcm_encrypt(kp, ivp, aadp, aadl, ptp, ptl, ctp, tagp);
        if (rc !== 0) throw new Error('AES-256-GCM encrypt failed');
        return { ciphertext: read(ctp, ptl), tag: read(tagp, 16) };
      });
    },

    aes256GcmDecrypt(key, iv, ciphertext, tag, aad = '') {
      return withArena(({ alloc, write, read }) => {
        const [kp] = write(key);
        const [ivp] = write(iv);
        const [aadp, aadl] = write(aad);
        const [ctp, ctl] = write(ciphertext);
        const [tagp] = write(tag);
        const ptp = alloc(ctl);
        const rc = exp.wasm_aes256_gcm_decrypt(kp, ivp, aadp, aadl, ctp, ctl, tagp, ptp);
        if (rc !== 0) throw new Error('AES-256-GCM authentication failed');
        return read(ptp, ctl);
      });
    },

    mlkem1024Keygen(seed64) {
      const s = seed64 ? toBytes(seed64) : randomBytes(64, 'mlkem-kg');
      return withArena(({ alloc, write, read }) => {
        const [dp] = write(s.subarray(0, 32));
        const [zp] = write(s.subarray(32, 64));
        const ekp = alloc(PARAMS.mlkem1024.ekBytes);
        const dkp = alloc(PARAMS.mlkem1024.dkBytes);
        exp.wasm_mlkem1024_keygen_internal(dp, zp, ekp, dkp);
        return { publicKey: read(ekp, PARAMS.mlkem1024.ekBytes), secretKey: read(dkp, PARAMS.mlkem1024.dkBytes) };
      });
    },

    mlkem1024Encaps(ek, m32) {
      const m = m32 ? toBytes(m32) : randomBytes(32, 'mlkem-enc');
      return withArena(({ alloc, write, read }) => {
        const [ekp] = write(ek);
        const [mp] = write(m);
        const ctp = alloc(PARAMS.mlkem1024.ctBytes);
        const ssp = alloc(32);
        const rc = exp.wasm_mlkem1024_encaps_internal(ekp, mp, ctp, ssp);
        if (rc !== 0) throw new Error('Invalid ML-KEM-1024 encapsulation key');
        return { ciphertext: read(ctp, PARAMS.mlkem1024.ctBytes), sharedSecret: read(ssp, 32) };
      });
    },

    mlkem1024Decaps(ct, dk) {
      return withArena(({ alloc, write, read }) => {
        const [ctp] = write(ct);
        const [dkp] = write(dk);
        const ssp = alloc(32);
        const rc = exp.wasm_mlkem1024_decaps(ctp, dkp, ssp);
        if (rc !== 0) throw new Error('Invalid ML-KEM-1024 decapsulation key');
        return read(ssp, 32);
      });
    },

    hybridKeygen(seed96) {
      const s = seed96 ? toBytes(seed96) : randomBytes(96, 'hybrid-kg');
      return withArena(({ alloc, write, read }) => {
        const [sp] = write(s);
        const pkp = alloc(PARAMS.hybrid.pkBytes);
        const skp = alloc(PARAMS.hybrid.skBytes);
        exp.wasm_hybrid_keygen_internal(sp, pkp, skp);
        return { publicKey: read(pkp, PARAMS.hybrid.pkBytes), secretKey: read(skp, PARAMS.hybrid.skBytes) };
      });
    },

    /** ISO/IEC 18033-2 FrodoKEM-1344-SHAKE (plain unstructured ring-degree-1 LWE; zero NTT, zero EC). */
    frodokem1344Keygen(seed112) {
      const s = seed112 ? toBytes(seed112) : randomBytes(PARAMS.frodokem1344.keygenRandBytes, 'frodo-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.frodokem1344.pkBytes);
          const skp = alloc(PARAMS.frodokem1344.skBytes);
          const rc = exp.wasm_frodokem1344_keygen_internal(sp, pkp, skp);
          if (rc !== 0) throw new Error(`FrodoKEM-1344 keygen failed (code ${rc})`);
          return { publicKey: read(pkp, PARAMS.frodokem1344.pkBytes), secretKey: read(skp, PARAMS.frodokem1344.skBytes) };
        });
      } finally {
        if (!seed112) s.fill(0);
      }
    },

    frodokem1344Encaps(publicKey, rand96) {
      const r = rand96 ? toBytes(rand96) : randomBytes(PARAMS.frodokem1344.encapsRandBytes, 'frodo-enc');
      try {
        return withArena(({ alloc, write, read }) => {
          const [pkp] = write(publicKey);
          const [rp] = write(r);
          const ctp = alloc(PARAMS.frodokem1344.ctBytes);
          const ssp = alloc(PARAMS.frodokem1344.ssBytes);
          const rc = exp.wasm_frodokem1344_encaps_internal(pkp, rp, ctp, ssp);
          if (rc !== 0) throw new Error(`FrodoKEM-1344 encaps failed (code ${rc})`);
          return { ciphertext: read(ctp, PARAMS.frodokem1344.ctBytes), sharedSecret: read(ssp, PARAMS.frodokem1344.ssBytes) };
        });
      } finally {
        if (!rand96) r.fill(0);
      }
    },

    frodokem1344Decaps(ciphertext, secretKey) {
      return withArena(({ alloc, write, read }) => {
        const [ctp] = write(ciphertext);
        const [skp] = write(secretKey);
        const ssp = alloc(PARAMS.frodokem1344.ssBytes);
        const rc = exp.wasm_frodokem1344_decaps(ctp, skp, ssp);
        if (rc !== 0) throw new Error(`FrodoKEM-1344 decaps failed (code ${rc})`);
        return read(ssp, PARAMS.frodokem1344.ssBytes);
      });
    },

    /** Conservative Triple-Hybrid keypair: X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE. */
    tripleKeygen(seed208) {
      const s = seed208 ? toBytes(seed208) : randomBytes(PARAMS.triple.seedBytes, 'triple-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.triple.pkBytes);
          const skp = alloc(PARAMS.triple.skBytes);
          const rc = exp.wasm_triple_keygen_internal(sp, pkp, skp);
          if (rc !== 0) throw new Error(`Triple-Hybrid keygen failed (code ${rc})`);
          return { publicKey: read(pkp, PARAMS.triple.pkBytes), secretKey: read(skp, PARAMS.triple.skBytes) };
        });
      } finally {
        if (!seed208) s.fill(0);
      }
    },

    /** NIST Round 4 HQC-5 (v5.1.0 code-based KEM; zero lattices, zero elliptic curves). */
    hqc256Keygen(seed32) {
      const s = seed32 ? toBytes(seed32) : randomBytes(PARAMS.hqc256.keygenRandBytes, 'hqc-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.hqc256.pkBytes);
          const skp = alloc(PARAMS.hqc256.skBytes);
          const rc = exp.wasm_hqc256_keygen_internal(sp, pkp, skp);
          if (rc !== 0) throw new Error(`HQC-5 keygen failed (code ${rc})`);
          return { publicKey: read(pkp, PARAMS.hqc256.pkBytes), secretKey: read(skp, PARAMS.hqc256.skBytes) };
        });
      } finally {
        if (!seed32) s.fill(0);
      }
    },

    hqc256Encaps(publicKey, rand48) {
      const r = rand48 ? toBytes(rand48) : randomBytes(PARAMS.hqc256.encapsRandBytes, 'hqc-enc');
      try {
        return withArena(({ alloc, write, read }) => {
          const [pkp] = write(publicKey);
          const [rp] = write(r);
          const ctp = alloc(PARAMS.hqc256.ctBytes);
          const ssp = alloc(PARAMS.hqc256.ssBytes);
          const rc = exp.wasm_hqc256_encaps_internal(pkp, rp, ctp, ssp);
          if (rc !== 0) throw new Error(`HQC-5 encaps failed (code ${rc})`);
          return { ciphertext: read(ctp, PARAMS.hqc256.ctBytes), sharedSecret: read(ssp, PARAMS.hqc256.ssBytes) };
        });
      } finally {
        if (!rand48) r.fill(0);
      }
    },

    hqc256Decaps(ciphertext, secretKey) {
      return withArena(({ alloc, write, read }) => {
        const [ctp] = write(ciphertext);
        const [skp] = write(secretKey);
        const ssp = alloc(PARAMS.hqc256.ssBytes);
        const rc = exp.wasm_hqc256_decaps(ctp, skp, ssp);
        if (rc !== 0) throw new Error(`HQC-5 decaps failed (code ${rc})`);
        return read(ssp, PARAMS.hqc256.ssBytes);
      });
    },

    /** Four-Family Quad-Hybrid keypair: X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5. */
    quadKeygen(seed240) {
      const s = seed240 ? toBytes(seed240) : randomBytes(PARAMS.quad.seedBytes, 'quad-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.quad.pkBytes);
          const skp = alloc(PARAMS.quad.skBytes);
          const rc = exp.wasm_quad_keygen_internal(sp, pkp, skp);
          if (rc !== 0) throw new Error(`Quad-Hybrid keygen failed (code ${rc})`);
          return { publicKey: read(pkp, PARAMS.quad.pkBytes), secretKey: read(skp, PARAMS.quad.skBytes) };
        });
      } finally {
        if (!seed240) s.fill(0);
      }
    },

    /** Unified keygen dispatcher for any `PARAMS.suite.*` (1..=6). */
    keygen(suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, seed = null) {
      switch (suite) {
        case PARAMS.suite.PURE_MLKEM1024:
          return this.mlkem1024Keygen(seed);
        case PARAMS.suite.HYBRID_X25519_MLKEM1024:
          return this.hybridKeygen(seed);
        case PARAMS.suite.TRIPLE_HYBRID:
          return this.tripleKeygen(seed);
        case PARAMS.suite.PURE_FRODOKEM1344:
          return this.frodokem1344Keygen(seed);
        case PARAMS.suite.QUAD_HYBRID:
          return this.quadKeygen(seed);
        case PARAMS.suite.PURE_HQC256:
          return this.hqc256Keygen(seed);
        default:
          throw new Error(`Unknown suite ${suite}`);
      }
    },
    vaultSeal(plaintext, publicKey, { suite = PARAMS.suite.PURE_MLKEM1024, aad = '' } = {}) {
      const pt = toBytes(plaintext);
      const rand = randomBytes(64, 'vault-seal');
      const kemLen = suiteParams(suite).ctBytes;
      const outCap = 8 + kemLen + pt.length + 16 + 32;
      return withArena(({ alloc, write, read }) => {
        const [pkp, pkl] = write(publicKey);
        const [ptp, ptl] = write(pt);
        const [aadp, aadl] = write(aad);
        const [rp] = write(rand);
        const outp = alloc(outCap);
        const n = exp.wasm_vault_seal(suite, pkp, pkl, ptp, ptl, aadp, aadl, rp, outp, outCap);
        if (n < 0) throw new Error(`vaultSeal failed (code ${n})`);
        return read(outp, n);
      });
    },

    vaultOpen(envelope, secretKey, { suite = PARAMS.suite.PURE_MLKEM1024, aad = '', asString = false } = {}) {
      const env = toBytes(envelope);
      const kemLen = suiteParams(suite).ctBytes;
      const maxPt = Math.max(0, env.length - (8 + kemLen + 16 + 32));
      const pt = withArena(({ alloc, write, read }) => {
        const [skp, skl] = write(secretKey);
        const [envp, envl] = write(env);
        const [aadp, aadl] = write(aad);
        const outp = alloc(Math.max(1, maxPt));
        const n = exp.wasm_vault_open(suite, skp, skl, envp, envl, aadp, aadl, outp, maxPt);
        if (n < 0) throw new Error(`Vault authentication failed (code ${n})`);
        return read(outp, n);
      });
      return asString ? td.decode(pt) : pt;
    },

    /** APQW v2 full CMT-4 envelope seal (256-bit PQ payload MAC, same wire overhead as v1). */
    vaultSealV2(plaintext, publicKey, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '' } = {}) {
      const pt = toBytes(plaintext);
      const rand = randomBytes(64, 'vault-seal-v2');
      const kemLen = suiteParams(suite).ctBytes;
      const outCap = 8 + kemLen + pt.length + 16 + 32;
      try {
        return withArena(({ alloc, write, read }) => {
          const [pkp, pkl] = write(publicKey);
          const [ptp, ptl] = write(pt);
          const [aadp, aadl] = write(aad);
          const [rp] = write(rand);
          const outp = alloc(outCap);
          const n = exp.wasm_vault_seal_v2(suite, pkp, pkl, ptp, ptl, aadp, aadl, rp, outp, outCap);
          if (n < 0) throw new Error(`vaultSealV2 failed (code ${n})`);
          return read(outp, n);
        });
      } finally {
        rand.fill(0);
      }
    },

    /** APQW v2 full CMT-4 envelope open (rejects v1 envelopes; wipes output on any failure). */
    vaultOpenV2(envelope, secretKey, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '', asString = false } = {}) {
      const env = toBytes(envelope);
      const kemLen = suiteParams(suite).ctBytes;
      const maxPt = Math.max(0, env.length - (8 + kemLen + 16 + 32));
      const pt = withArena(({ alloc, write, read }) => {
        const [skp, skl] = write(secretKey);
        const [envp, envl] = write(env);
        const [aadp, aadl] = write(aad);
        const outp = alloc(Math.max(1, maxPt));
        const n = exp.wasm_vault_open_v2(suite, skp, skl, envp, envl, aadp, aadl, outp, maxPt);
        if (n < 0) throw new Error(`Vault v2 authentication failed (code ${n})`);
        return read(outp, n);
      });
      return asString ? td.decode(pt) : pt;
    },

    mldsa87Keygen(seed32) {
      const s = seed32 ? toBytes(seed32) : randomBytes(32, 'mldsa-kg');
      return withArena(({ alloc, write, read }) => {
        const [sp] = write(s);
        const pkp = alloc(PARAMS.mldsa87.pkBytes);
        const skp = alloc(PARAMS.mldsa87.skBytes);
        exp.wasm_mldsa87_keygen_internal(sp, pkp, skp);
        return { publicKey: read(pkp, PARAMS.mldsa87.pkBytes), secretKey: read(skp, PARAMS.mldsa87.skBytes) };
      });
    },

    mldsa87Sign(secretKey, message, { ctx = '', rnd32 = null, deterministic = false } = {}) {
      const rnd = deterministic ? new Uint8Array(32) : (rnd32 ? toBytes(rnd32) : randomBytes(32, 'mldsa-sig'));
      return withArena(({ alloc, write, read }) => {
        const [skp] = write(secretKey);
        const [mp, ml] = write(message);
        const [cp, cl] = write(ctx);
        const [rp] = write(rnd);
        const sigp = alloc(PARAMS.mldsa87.sigBytes);
        const rc = exp.wasm_mldsa87_sign_pure(skp, mp, ml, cp, cl, rp, sigp);
        if (rc !== 0) throw new Error('ML-DSA-87 sign failed');
        return read(sigp, PARAMS.mldsa87.sigBytes);
      });
    },

    mldsa87Verify(publicKey, message, signature, { ctx = '' } = {}) {
      return withArena(({ write }) => {
        const [pkp] = write(publicKey);
        const [mp, ml] = write(message);
        const [cp, cl] = write(ctx);
        const [sp, sl] = write(signature);
        return exp.wasm_mldsa87_verify_pure(pkp, mp, ml, cp, cl, sp, sl) === 1;
      });
    },

    slhdsa256sKeygen(seed96) {
      const s = seed96 ? toBytes(seed96) : randomBytes(96, 'slhdsa-kg');
      return withArena(({ alloc, write, read }) => {
        const [s1] = write(s.subarray(0, 32));
        const [s2] = write(s.subarray(32, 64));
        const [s3] = write(s.subarray(64, 96));
        const pkp = alloc(PARAMS.slhdsa256s.pkBytes);
        const skp = alloc(PARAMS.slhdsa256s.skBytes);
        exp.wasm_slhdsa256s_keygen_internal(s1, s2, s3, pkp, skp);
        return { publicKey: read(pkp, PARAMS.slhdsa256s.pkBytes), secretKey: read(skp, PARAMS.slhdsa256s.skBytes) };
      });
    },

    slhdsa256sSign(secretKey, message, { ctx = '', deterministic = false } = {}) {
      const hasRnd = deterministic ? 0 : 1;
      const rnd = deterministic ? new Uint8Array(32) : randomBytes(32, 'slhdsa-sig');
      return withArena(({ alloc, write, read }) => {
        const [skp] = write(secretKey);
        const [mp, ml] = write(message);
        const [cp, cl] = write(ctx);
        const [rp] = write(rnd);
        const sigp = alloc(PARAMS.slhdsa256s.sigBytes);
        const rc = exp.wasm_slhdsa256s_sign_pure(skp, mp, ml, cp, cl, rp, hasRnd, sigp);
        if (rc !== 0) throw new Error('SLH-DSA-SHAKE-256s sign failed');
        return read(sigp, PARAMS.slhdsa256s.sigBytes);
      });
    },

    slhdsa256sVerify(publicKey, message, signature, { ctx = '' } = {}) {
      return withArena(({ write }) => {
        const [pkp] = write(publicKey);
        const [mp, ml] = write(message);
        const [cp, cl] = write(ctx);
        const [sp, sl] = write(signature);
        return exp.wasm_slhdsa256s_verify_pure(pkp, mp, ml, cp, cl, sp, sl) === 1;
      });
    },

    /** Stripping-resistant composite hybrid signatures (ML-DSA-87 + SLH-DSA-SHAKE-256s). */
    hybridSigKeygen(seed128) {
      const s = seed128 ? toBytes(seed128) : randomBytes(PARAMS.hybridSig.seedBytes, 'hybsig-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.hybridSig.pkBytes);
          const skp = alloc(PARAMS.hybridSig.skBytes);
          const rc = exp.wasm_hybrid_sig_keygen_internal(sp, pkp, skp);
          if (rc !== 0) throw new Error(`Hybrid signature keygen failed (code ${rc})`);
          return { publicKey: read(pkp, PARAMS.hybridSig.pkBytes), secretKey: read(skp, PARAMS.hybridSig.skBytes) };
        });
      } finally {
        if (!seed128) s.fill(0);
      }
    },

    hybridSigSign(publicKey, secretKey, message, { ctx = '', rand64 = null, deterministic = false } = {}) {
      const r = deterministic ? new Uint8Array(64) : (rand64 ? toBytes(rand64) : randomBytes(64, 'hybsig-sign'));
      try {
        return withArena(({ alloc, write, read }) => {
          const [pkp] = write(publicKey);
          const [skp] = write(secretKey);
          const [mp, ml] = write(message);
          const [cp, cl] = write(ctx);
          const [rp] = write(r);
          const sigp = alloc(PARAMS.hybridSig.sigBytes);
          const rc = exp.wasm_hybrid_sig_sign(pkp, skp, mp, ml, cp, cl, rp, deterministic ? 1 : 0, sigp);
          if (rc !== 0) throw new Error(`Hybrid signature sign failed (code ${rc})`);
          return read(sigp, PARAMS.hybridSig.sigBytes);
        });
      } finally {
        if (!deterministic && !rand64) r.fill(0);
      }
    },

    hybridSigVerify(publicKey, message, signature, { ctx = '' } = {}) {
      return withArena(({ write }) => {
        const [pkp] = write(publicKey);
        const [mp, ml] = write(message);
        const [cp, cl] = write(ctx);
        const [sp, sl] = write(signature);
        return exp.wasm_hybrid_sig_verify(pkp, mp, ml, cp, cl, sp, sl) === 1;
      });
    },

    /** Opaque in-WASM key slots: secret keys remain inside WASM linear memory (never copied to JS heap). */
    slotKeygenVault(slotId, suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, seed = null) {
      const seedLen = slotSeedBytes(suite);
      const s = seed ? toBytes(seed) : randomBytes(seedLen, 'slot-vault-kg');
      if (s.length !== seedLen) throw new Error(`Suite ${suite} slot keygen needs a ${seedLen}-byte seed`);
      const pkLen = suiteParams(suite).pkBytes;
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(pkLen);
          const n = exp.wasm_slot_keygen_vault_v2(slotId, suite, sp, seedLen, pkp, pkLen);
          if (n < 0) throw new Error(`Slot keygen failed (code ${n})`);
          return { slotId, suite, publicKey: read(pkp, n) };
        });
      } finally {
        if (!seed) s.fill(0);
      }
    },

    slotKeygenMldsa87(slotId, seed32 = null) {
      const s = seed32 ? toBytes(seed32) : randomBytes(32, 'slot-mldsa-kg');
      try {
        return withArena(({ alloc, write, read }) => {
          const [sp] = write(s);
          const pkp = alloc(PARAMS.mldsa87.pkBytes);
          const n = exp.wasm_slot_keygen_mldsa87(slotId, sp, pkp);
          if (n < 0) throw new Error(`Slot ML-DSA keygen failed (code ${n})`);
          return { slotId, publicKey: read(pkp, n) };
        });
      } finally {
        if (!seed32) s.fill(0);
      }
    },

    slotVaultOpen(slotId, envelope, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '', asString = false } = {}) {
      const env = toBytes(envelope);
      const kemLen = suiteParams(suite).ctBytes;
      const maxPt = Math.max(0, env.length - (8 + kemLen + 16 + 32));
      const pt = withArena(({ alloc, write, read }) => {
        const [envp, envl] = write(env);
        const [aadp, aadl] = write(aad);
        const outp = alloc(Math.max(1, maxPt));
        const n = exp.wasm_slot_vault_open(slotId, suite, envp, envl, aadp, aadl, outp, maxPt);
        if (n < 0) throw new Error(`Slot vault authentication failed (code ${n})`);
        return read(outp, n);
      });
      return asString ? td.decode(pt) : pt;
    },

    slotVaultOpenV2(slotId, envelope, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '', asString = false } = {}) {
      const env = toBytes(envelope);
      const kemLen = suiteParams(suite).ctBytes;
      const maxPt = Math.max(0, env.length - (8 + kemLen + 16 + 32));
      const pt = withArena(({ alloc, write, read }) => {
        const [envp, envl] = write(env);
        const [aadp, aadl] = write(aad);
        const outp = alloc(Math.max(1, maxPt));
        const n = exp.wasm_slot_vault_open_v2(slotId, suite, envp, envl, aadp, aadl, outp, maxPt);
        if (n < 0) throw new Error(`Slot vault v2 authentication failed (code ${n})`);
        return read(outp, n);
      });
      return asString ? td.decode(pt) : pt;
    },

    slotMldsa87Sign(slotId, message, { ctx = '', rnd32 = null, deterministic = false } = {}) {
      const rnd = deterministic ? new Uint8Array(32) : (rnd32 ? toBytes(rnd32) : randomBytes(32, 'slot-mldsa-sig'));
      try {
        return withArena(({ alloc, write, read }) => {
          const [mp, ml] = write(message);
          const [cp, cl] = write(ctx);
          const [rp] = write(rnd);
          const sigp = alloc(PARAMS.mldsa87.sigBytes);
          const rc = exp.wasm_slot_mldsa87_sign_pure(slotId, mp, ml, cp, cl, rp, sigp);
          if (rc !== 0) throw new Error(`Slot ML-DSA sign failed (code ${rc})`);
          return read(sigp, PARAMS.mldsa87.sigBytes);
        });
      } finally {
        if (!deterministic && !rnd32) rnd.fill(0);
      }
    },

    slotDestroy: (slotId) => exp.wasm_slot_destroy(slotId) === 0,
    slotWipeAll: () => exp.wasm_slot_wipe_all(),

    /** APQS v1 chunked STREAM AEAD for arbitrary-length messages inside the fixed WASM arena. */
    streamSealInit(publicKey, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '', rand64 = null } = {}) {
      const r = rand64 ? toBytes(rand64) : randomBytes(64, 'apqs-seal');
      const hdrLen = streamHeaderBytes(suite);
      try {
        return withArena(({ alloc, write, read }) => {
          const [pkp, pkl] = write(publicKey);
          const [aadp, aadl] = write(aad);
          const [rp] = write(r);
          const hdrp = alloc(hdrLen);
          const n = exp.wasm_stream_seal_init(suite, pkp, pkl, aadp, aadl, rp, hdrp, hdrLen);
          if (n < 0) throw new Error(`APQS stream init_seal failed (code ${n})`);
          return read(hdrp, n);
        });
      } finally {
        if (!rand64) r.fill(0);
      }
    },

    streamSealChunk(chunk, isFinal = false) {
      const pt = toBytes(chunk);
      return withArena(({ alloc, write, read }) => {
        const [ptp, ptl] = write(pt);
        const outp = alloc(ptl + PARAMS.stream.tagBytes);
        const n = exp.wasm_stream_seal_chunk(ptp, ptl, isFinal ? 1 : 0, outp, ptl + PARAMS.stream.tagBytes);
        if (n < 0) throw new Error(`APQS stream seal_chunk failed (code ${n})`);
        return read(outp, n);
      });
    },

    streamOpenInit(secretKey, header, { suite = PARAMS.suite.HYBRID_X25519_MLKEM1024, aad = '' } = {}) {
      return withArena(({ write }) => {
        const [skp, skl] = write(secretKey);
        const [hdrp, hdrl] = write(header);
        const [aadp, aadl] = write(aad);
        const rc = exp.wasm_stream_open_init(suite, skp, skl, hdrp, hdrl, aadp, aadl);
        if (rc !== 0) throw new Error(`APQS stream authentication failed (code ${rc})`);
        return true;
      });
    },

    streamOpenChunk(ctAndTag, isFinal = false) {
      const ct = toBytes(ctAndTag);
      const maxPt = Math.max(1, ct.length - PARAMS.stream.tagBytes);
      return withArena(({ alloc, write, read }) => {
        const [ctp, ctl] = write(ct);
        const outp = alloc(maxPt);
        const n = exp.wasm_stream_open_chunk(ctp, ctl, isFinal ? 1 : 0, outp, maxPt);
        if (n < 0) throw new Error(`APQS stream chunk authentication failed (code ${n})`);
        return read(outp, n);
      });
    },

    streamReset: () => exp.wasm_stream_reset(),

    /** Scan entire WASM linear memory for any surviving copy of `secretBytes`. */
    scanMemoryForSecret(secretBytes) {
      const needle = toBytes(secretBytes);
      const hay = new Uint8Array(mem.buffer);
      outer: for (let i = 0; i <= hay.length - needle.length; i++) {
        if (hay[i] !== needle[0]) continue;
        for (let j = 1; j < needle.length; j++) {
          if (hay[i + j] !== needle[j]) continue outer;
        }
        return i;
      }
      return -1;
    },
  };
}

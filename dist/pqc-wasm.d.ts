export type BytesInput = Uint8Array | ArrayBufferView | ArrayLike<number> | string;

export declare const PARAMS: Readonly<{
  mlkem1024: { ekBytes: 1568; dkBytes: 3168; ctBytes: 1568; ssBytes: 32 };
  hybrid: { pkBytes: 1600; skBytes: 3232; ctBytes: 1600; ssBytes: 32 };
  frodokem1344: { pkBytes: 21520; skBytes: 43088; ctBytes: 21696; ssBytes: 32; keygenRandBytes: 112; encapsRandBytes: 96 };
  triple: { pkBytes: 23120; skBytes: 46320; ctBytes: 23296; seedBytes: 208 };
  hqc256: { pkBytes: 7237; skBytes: 32; ctBytes: 14421; ssBytes: 32; keygenRandBytes: 32; encapsRandBytes: 48 };
  quad: { pkBytes: 30357; skBytes: 46352; ctBytes: 37717; seedBytes: 240 };
  mldsa87: { pkBytes: 2592; skBytes: 4896; sigBytes: 4627 };
  slhdsa256s: { pkBytes: 64; skBytes: 128; sigBytes: 29792 };
  hybridSig: { pkBytes: 2656; skBytes: 5024; sigBytes: 34419; seedBytes: 128; randBytes: 64 };
  suite: { PURE_MLKEM1024: 1; HYBRID_X25519_MLKEM1024: 2; TRIPLE_HYBRID: 3; PURE_FRODOKEM1344: 4; QUAD_HYBRID: 5; PURE_HQC256: 6 };
  stream: { pureHeaderBytes: 1608; hybridHeaderBytes: 1640; tripleHeaderBytes: 23336; frodoHeaderBytes: 21736; quadHeaderBytes: 37757; hqcHeaderBytes: 14461; tagBytes: 16 };
  maxKeySlots: 8;
}>;

/**
 * Vault suite identifier.
 * 1: ML-KEM-1024. 2: X25519 + ML-KEM-1024. 3: X25519 + ML-KEM-1024 + FrodoKEM-1344.
 * 4: FrodoKEM-1344 only (no elliptic curves, no polynomial rings).
 * 5: X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5 (four independent hard-problem families).
 * 6: HQC-5 only (code-based QCSD; no lattices, no elliptic curves).
 */
export type SuiteId = 1 | 2 | 3 | 4 | 5 | 6;

/** Public key, secret key and KEM ciphertext sizes for a suite. */
export declare function suiteParams(suite: SuiteId): { pkBytes: number; skBytes: number; ctBytes: number };

export declare class SecretBytes implements Disposable {
  constructor(bytes: Uint8Array | ArrayLike<number>);
  readonly length: number;
  readonly bytes: Uint8Array;
  readonly disposed: boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
}

export declare function decodeBase64(b64: string): Uint8Array;
export declare function encodeBase64(bytes: Uint8Array): string;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;

export interface RigidityReport {
  ok: boolean;
  mask: number;
  hex: string;
  pillars: {
    keccakLfsr: boolean;
    bitslicedAesSbox: boolean;
    curve25519RigidA: boolean;
    mlkem1024NttZetas: boolean;
    mldsa87NttZetas: boolean;
    slhdsa256sHashOnly: boolean;
    frodokem1344UnstructuredLwe: boolean;
    hqc256CodeBased: boolean;
  };
}

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface PqcWasmInstance {
  readonly wasmBytesLength: number;
  readonly hostImportsCount: number;
  memoryByteLength(): number;
  wipeArena(): void;
  reseedDrbg(personalization?: BytesInput): void;
  randomBytes(len: number, extra?: BytesInput): Uint8Array;
  verifyParameterRigidity(): RigidityReport;

  sha3_256(data: BytesInput): Uint8Array;
  sha3_512(data: BytesInput): Uint8Array;
  shake256(data: BytesInput, outLen?: number): Uint8Array;
  kmac256(key: BytesInput, data: BytesInput, customization?: BytesInput, outLen?: number): Uint8Array;

  aes256GcmEncrypt(key: BytesInput, iv: BytesInput, plaintext: BytesInput, aad?: BytesInput): { ciphertext: Uint8Array; tag: Uint8Array };
  aes256GcmDecrypt(key: BytesInput, iv: BytesInput, ciphertext: BytesInput, tag: BytesInput, aad?: BytesInput): Uint8Array;

  mlkem1024Keygen(seed64?: BytesInput): KeyPair;
  mlkem1024Encaps(ek: BytesInput, m32?: BytesInput): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  mlkem1024Decaps(ct: BytesInput, dk: BytesInput): Uint8Array;

  hybridKeygen(seed96?: BytesInput): KeyPair;

  frodokem1344Keygen(seed112?: BytesInput): KeyPair;
  frodokem1344Encaps(publicKey: BytesInput, rand96?: BytesInput): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  frodokem1344Decaps(ciphertext: BytesInput, secretKey: BytesInput): Uint8Array;

  tripleKeygen(seed208?: BytesInput): KeyPair;
  hqc256Keygen(seed32?: BytesInput): KeyPair;
  hqc256Encaps(publicKey: BytesInput, rand48?: BytesInput): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  hqc256Decaps(ciphertext: BytesInput, secretKey: BytesInput): Uint8Array;
  quadKeygen(seed240?: BytesInput): KeyPair;
  /** Key generation for any suite. Seed lengths: 64 (suite 1), 96 (suite 2), 208 (suite 3), 112 (suite 4), 240 (suite 5), 32 (suite 6). */
  keygen(suite?: SuiteId, seed?: BytesInput | null): KeyPair;

  vaultSeal(plaintext: BytesInput, publicKey: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput }): Uint8Array;
  vaultOpen(envelope: BytesInput, secretKey: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput; asString?: false }): Uint8Array;
  vaultOpen(envelope: BytesInput, secretKey: BytesInput, opts: { suite?: SuiteId; aad?: BytesInput; asString: true }): string;
  vaultSealV2(plaintext: BytesInput, publicKey: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput }): Uint8Array;
  vaultOpenV2(envelope: BytesInput, secretKey: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput; asString?: false }): Uint8Array;
  vaultOpenV2(envelope: BytesInput, secretKey: BytesInput, opts: { suite?: SuiteId; aad?: BytesInput; asString: true }): string;

  mldsa87Keygen(seed32?: BytesInput): KeyPair;
  mldsa87Sign(secretKey: BytesInput, message: BytesInput, opts?: { ctx?: BytesInput; rnd32?: BytesInput | null; deterministic?: boolean }): Uint8Array;
  mldsa87Verify(publicKey: BytesInput, message: BytesInput, signature: BytesInput, opts?: { ctx?: BytesInput }): boolean;

  slhdsa256sKeygen(seed96?: BytesInput): KeyPair;
  slhdsa256sSign(secretKey: BytesInput, message: BytesInput, opts?: { ctx?: BytesInput; deterministic?: boolean }): Uint8Array;
  slhdsa256sVerify(publicKey: BytesInput, message: BytesInput, signature: BytesInput, opts?: { ctx?: BytesInput }): boolean;

  hybridSigKeygen(seed128?: BytesInput): KeyPair;
  hybridSigSign(publicKey: BytesInput, secretKey: BytesInput, message: BytesInput, opts?: { ctx?: BytesInput; rand64?: BytesInput | null; deterministic?: boolean }): Uint8Array;
  hybridSigVerify(publicKey: BytesInput, message: BytesInput, signature: BytesInput, opts?: { ctx?: BytesInput }): boolean;

  /** Seed lengths: 96 (suites 1 and 2), 208 (suite 3), 112 (suite 4). */
  slotKeygenVault(slotId: number, suite?: SuiteId, seed?: BytesInput | null): { slotId: number; suite: number; publicKey: Uint8Array };
  slotKeygenMldsa87(slotId: number, seed32?: BytesInput | null): { slotId: number; publicKey: Uint8Array };
  slotVaultOpen(slotId: number, envelope: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput; asString?: false }): Uint8Array;
  slotVaultOpen(slotId: number, envelope: BytesInput, opts: { suite?: SuiteId; aad?: BytesInput; asString: true }): string;
  slotVaultOpenV2(slotId: number, envelope: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput; asString?: false }): Uint8Array;
  slotVaultOpenV2(slotId: number, envelope: BytesInput, opts: { suite?: SuiteId; aad?: BytesInput; asString: true }): string;
  slotMldsa87Sign(slotId: number, message: BytesInput, opts?: { ctx?: BytesInput; rnd32?: BytesInput | null; deterministic?: boolean }): Uint8Array;
  slotDestroy(slotId: number): boolean;
  slotWipeAll(): void;

  streamSealInit(publicKey: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput; rand64?: BytesInput | null }): Uint8Array;
  streamSealChunk(chunk: BytesInput, isFinal?: boolean): Uint8Array;
  streamOpenInit(secretKey: BytesInput, header: BytesInput, opts?: { suite?: SuiteId; aad?: BytesInput }): boolean;
  streamOpenChunk(ctAndTag: BytesInput, isFinal?: boolean): Uint8Array;
  streamReset(): void;

  scanMemoryForSecret(secretBytes: BytesInput): number;
}

export interface LoadPqcWasmOptions {
  /** Load the WASM SIMD128 build (`pqc_core_simd128.wasm`) instead of portable `pqc_core.wasm`. */
  simd?: boolean;
}

export declare function loadPqcWasm(
  wasmSource?: Uint8Array | ArrayBuffer | ArrayBufferView | LoadPqcWasmOptions,
): Promise<PqcWasmInstance>;

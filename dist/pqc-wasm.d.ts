export type BytesInput = Uint8Array | ArrayBufferView | ArrayLike<number> | string;

export declare const PARAMS: Readonly<{
  mlkem1024: { ekBytes: 1568; dkBytes: 3168; ctBytes: 1568; ssBytes: 32 };
  hybrid: { pkBytes: 1600; skBytes: 3232; ctBytes: 1600; ssBytes: 32 };
  mldsa87: { pkBytes: 2592; skBytes: 4896; sigBytes: 4627 };
  slhdsa256s: { pkBytes: 64; skBytes: 128; sigBytes: 29792 };
  suite: { PURE_MLKEM1024: 1; HYBRID_X25519_MLKEM1024: 2 };
  stream: { pureHeaderBytes: 1608; hybridHeaderBytes: 1640; tagBytes: 16 };
  maxKeySlots: 8;
}>;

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
  vaultSeal(plaintext: BytesInput, publicKey: BytesInput, opts?: { suite?: 1 | 2; aad?: BytesInput }): Uint8Array;
  vaultOpen(envelope: BytesInput, secretKey: BytesInput, opts?: { suite?: 1 | 2; aad?: BytesInput; asString?: false }): Uint8Array;
  vaultOpen(envelope: BytesInput, secretKey: BytesInput, opts: { suite?: 1 | 2; aad?: BytesInput; asString: true }): string;

  mldsa87Keygen(seed32?: BytesInput): KeyPair;
  mldsa87Sign(secretKey: BytesInput, message: BytesInput, opts?: { ctx?: BytesInput; rnd32?: BytesInput | null; deterministic?: boolean }): Uint8Array;
  mldsa87Verify(publicKey: BytesInput, message: BytesInput, signature: BytesInput, opts?: { ctx?: BytesInput }): boolean;

  slhdsa256sKeygen(seed96?: BytesInput): KeyPair;
  slhdsa256sSign(secretKey: BytesInput, message: BytesInput, opts?: { ctx?: BytesInput; deterministic?: boolean }): Uint8Array;
  slhdsa256sVerify(publicKey: BytesInput, message: BytesInput, signature: BytesInput, opts?: { ctx?: BytesInput }): boolean;

  slotKeygenVault(slotId: number, suite?: 1 | 2, seed96?: BytesInput | null): { slotId: number; suite: number; publicKey: Uint8Array };
  slotKeygenMldsa87(slotId: number, seed32?: BytesInput | null): { slotId: number; publicKey: Uint8Array };
  slotVaultOpen(slotId: number, envelope: BytesInput, opts?: { suite?: 1 | 2; aad?: BytesInput; asString?: false }): Uint8Array;
  slotVaultOpen(slotId: number, envelope: BytesInput, opts: { suite?: 1 | 2; aad?: BytesInput; asString: true }): string;
  slotMldsa87Sign(slotId: number, message: BytesInput, opts?: { ctx?: BytesInput; rnd32?: BytesInput | null; deterministic?: boolean }): Uint8Array;
  slotDestroy(slotId: number): boolean;
  slotWipeAll(): void;

  streamSealInit(publicKey: BytesInput, opts?: { suite?: 1 | 2; aad?: BytesInput; rand64?: BytesInput | null }): Uint8Array;
  streamSealChunk(chunk: BytesInput, isFinal?: boolean): Uint8Array;
  streamOpenInit(secretKey: BytesInput, header: BytesInput, opts?: { suite?: 1 | 2; aad?: BytesInput }): boolean;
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

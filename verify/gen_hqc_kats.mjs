// Regenerates kats/nist-hqc5-kats.json from the official HQC-5 v5.1.0 reference
// KAT response file (gitlab.com/pqc-hqc/hqc, kats/ref/hqc-5/PQCkemKAT_32.rsp).
//
// The .rsp file lists, per vector, a 48-byte DRBG seed plus pk / sk / ct / ss. The reference
// harness feeds that seed to the NIST AES-256-CTR-DRBG and draws:
//   - 32 bytes for key generation (seed_kem = dk_kem)
//   - 32 bytes for encapsulation message m
//   - 16 bytes for encapsulation salt
// This script replays the exact DRBG sequence so deterministic `*_internal` entry points can
// be driven directly, storing SHA-256 digests of pk / ct alongside raw sk (32 B) and ss (32 B).
//
// Usage: node verify/gen_hqc_kats.mjs [path-to-PQCkemKAT_32.rsp]

import { createCipheriv, createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const SOURCE_URL =
  'https://gitlab.com/pqc-hqc/hqc/-/raw/06567ccbad10580d78dd7863b15d23f41076d57f/kats/ref/hqc-5/PQCkemKAT_32.rsp';
const OUT = path.join(here, '..', 'kats', 'nist-hqc5-kats.json');

const PK_BYTES = 7237;
const SK_BYTES = 32;
const CT_BYTES = 14421;
const SS_BYTES = 32;
const KEYGEN_RAND_BYTES = 32;
const ENCAPS_RAND_BYTES = 48;

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function aes256Ecb(key, block16) {
  const c = createCipheriv('aes-256-ecb', key, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(block16), c.final()]);
}

function incrementCounter(v) {
  for (let j = 15; j >= 0; j--) {
    if (v[j] === 0xff) {
      v[j] = 0;
    } else {
      v[j]++;
      break;
    }
  }
}

function drbgUpdate(provided, key, v) {
  const temp = Buffer.alloc(48);
  for (let i = 0; i < 3; i++) {
    incrementCounter(v);
    aes256Ecb(key, v).copy(temp, i * 16);
  }
  if (provided) for (let i = 0; i < 48; i++) temp[i] ^= provided[i];
  temp.copy(key, 0, 0, 32);
  temp.copy(v, 0, 32, 48);
}

function nistKatDrbg(seed48) {
  const key = Buffer.alloc(32, 0);
  const v = Buffer.alloc(16, 0);
  drbgUpdate(seed48, key, v);
  return (n) => {
    const out = Buffer.alloc(n);
    let pos = 0;
    while (pos < n) {
      incrementCounter(v);
      const blk = aes256Ecb(key, v);
      const take = Math.min(16, n - pos);
      blk.copy(out, pos, 0, take);
      pos += take;
    }
    drbgUpdate(null, key, v);
    return out;
  };
}

const rspText = process.argv[2]
  ? fs.readFileSync(process.argv[2], 'utf8')
  : await (await fetch(SOURCE_URL)).text();

const vectors = [];
for (const block of rspText.split(/\r?\n\r?\n/)) {
  if (!block.includes('count = ')) continue;
  const rec = {};
  for (const line of block.split(/\r?\n/)) {
    const m = line.match(/^(\w+)\s*=\s*(.+)$/);
    if (m) rec[m[1]] = m[2].trim();
  }
  const pk = Buffer.from(rec.pk, 'hex');
  const sk = Buffer.from(rec.sk, 'hex');
  const ct = Buffer.from(rec.ct, 'hex');
  const ss = Buffer.from(rec.ss, 'hex');
  if (pk.length !== PK_BYTES || sk.length !== SK_BYTES || ct.length !== CT_BYTES || ss.length !== SS_BYTES) {
    throw new Error(`count ${rec.count}: unexpected field length`);
  }
  const randombytes = nistKatDrbg(Buffer.from(rec.seed, 'hex'));
  const keygenRand = randombytes(KEYGEN_RAND_BYTES);
  const mBytes = randombytes(32);
  const saltBytes = randombytes(16);
  const encapsRand = Buffer.concat([mBytes, saltBytes]);
  if (!keygenRand.equals(sk)) {
    throw new Error(`count ${rec.count}: DRBG keygenRand != sk`);
  }
  if (!saltBytes.equals(ct.subarray(ct.length - 16))) {
    throw new Error(`count ${rec.count}: DRBG salt != ct suffix`);
  }
  vectors.push({
    count: Number(rec.count),
    seed: rec.seed.toLowerCase(),
    keygenRand: keygenRand.toString('hex'),
    encapsRand: encapsRand.toString('hex'),
    pkSha256: sha256(pk),
    skSha256: sha256(sk),
    ctSha256: sha256(ct),
    ss: rec.ss.toLowerCase(),
  });
}

if (vectors.length !== 100) throw new Error(`expected 100 vectors, parsed ${vectors.length}`);

const doc = {
  source: SOURCE_URL,
  sourceSha256: sha256(Buffer.from(rspText, 'utf8')),
  algorithm: 'HQC-5 (NIST Round 4 Code-Based KEM, v5.1.0)',
  note:
    'keygenRand (32 B) and encapsRand (m[32] || salt[16] = 48 B) are drawn from the NIST AES-256-CTR-DRBG seeded with `seed` (32 B, then 32 B, then 16 B). pk / sk / ct are stored as SHA-256 digests.',
  params: {
    n: 57637,
    n1: 90,
    n2: 640,
    k: 32,
    t: 29,
    omega: 132,
    omegaR: 150,
    omegaE: 150,
    pkBytes: PK_BYTES,
    skBytes: SK_BYTES,
    ctBytes: CT_BYTES,
    ssBytes: SS_BYTES,
    keygenRandBytes: KEYGEN_RAND_BYTES,
    encapsRandBytes: ENCAPS_RAND_BYTES,
  },
  vectors,
};

fs.writeFileSync(OUT, JSON.stringify(doc, null, 1) + '\n');
console.log(`wrote ${vectors.length} vectors to ${path.relative(process.cwd(), OUT)} (${fs.statSync(OUT).size} bytes)`);
console.log(`source sha256 ${doc.sourceSha256}`);

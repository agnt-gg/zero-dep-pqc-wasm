// Regenerates kats/iso-frodokem1344-shake-kats.json from the official FrodoKEM reference
// KAT response file (microsoft/PQCrypto-LWEKE, FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp).
//
// The .rsp file lists, per vector, a 48-byte DRBG seed plus pk / sk / ct / ss. The reference
// harness feeds that seed to the NIST AES-256-CTR-DRBG and draws 112 bytes for key generation
// (s || seedSE || z) and then 96 bytes for encapsulation (mu || salt). This script replays the
// DRBG so the deterministic `*_internal` entry points can be driven directly, and stores SHA-256
// digests of pk / sk / ct (the raw values are ~86 KB per vector) alongside the 32-byte ss.
//
// Usage: node verify/gen_frodo_kats.mjs [path-to-PQCkemKAT_43088_shake.rsp]
// With no argument the file is downloaded from the reference repository.

import { createCipheriv, createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const SOURCE_URL =
  'https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/master/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp';
const OUT = path.join(here, '..', 'kats', 'iso-frodokem1344-shake-kats.json');

const PK_BYTES = 21520;
const SK_BYTES = 43088;
const CT_BYTES = 21696;
const SS_BYTES = 32;
const KEYGEN_RAND_BYTES = 112;
const ENCAPS_RAND_BYTES = 96;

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
  const encapsRand = randombytes(ENCAPS_RAND_BYTES);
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
  algorithm: 'FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026)',
  note:
    'keygenRand / encapsRand are the bytes the reference harness draws from the NIST AES-256-CTR-DRBG seeded with `seed`. pk / sk / ct are stored as SHA-256 digests.',
  params: {
    n: 1344,
    nbar: 8,
    logq: 16,
    extractedBits: 4,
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

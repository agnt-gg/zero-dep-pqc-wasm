import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const cacheDir = path.join(here, '.ratchet', 'cache');

export const files = [
  'Cargo.toml',
  'src/lib.rs',
  'src/ct.rs',
  'src/keccak.rs',
  'src/rigidity.rs',
  'src/aes_gcm.rs',
  'src/x25519.rs',
  'src/mlkem1024.rs',
  'src/mldsa87.rs',
  'src/slhdsa256s.rs',
  'src/frodokem1344.rs',
  'src/hybrid_sig.rs',
  'src/secret.rs',
  'src/simd.rs',
  'src/envelope.rs',
  'dist/pqc-wasm.mjs',
  'demo.html',
];

const sha = (text) => createHash('sha256').update(text || '').digest('hex');

const auditCache = new Map();
function runAudit(combinedHash, manifest) {
  if (auditCache.has(combinedHash)) return auditCache.get(combinedHash);
  fs.mkdirSync(cacheDir, { recursive: true });
  const cacheFile = path.join(cacheDir, `${combinedHash.slice(0, 20)}.json`);
  if (fs.existsSync(cacheFile)) {
    const cached = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    auditCache.set(combinedHash, cached);
    return cached;
  }

  // Check if manifest matches current disk working copy; if not, materialize into tmp-build
  let buildDir = here;
  let tmpDir = null;
  const matchesDisk = files.every((f) => {
    const p = path.join(here, f);
    const disk = fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : '';
    return disk === (manifest[f] || '');
  });
  if (!matchesDisk) {
    tmpDir = path.join(here, '.ratchet', `tmp-${combinedHash.slice(0, 10)}`);
    fs.rmSync(tmpDir, { recursive: true, force: true });
    for (const f of files) {
      const dest = path.join(tmpDir, f);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, manifest[f] || '');
    }
    buildDir = tmpDir;
  }

  try {
    const out = execFileSync(process.execPath, [path.join(here, 'ratchet-checks.mjs'), buildDir], {
      cwd: here,
      encoding: 'utf8',
      timeout: 300_000,
      env: { ...process.env, NODE_ENV: '', CARGO_TARGET_DIR: path.join(buildDir, 'target') },
    });
    const line = out.trim().split('\n').pop();
    const parsed = JSON.parse(line);
    fs.writeFileSync(cacheFile, JSON.stringify(parsed));
    auditCache.set(combinedHash, parsed);
    return parsed;
  } catch (err) {
    const raw = (err.stdout || err.stderr || err.message || 'audit failed').toString().trim();
    const lastLine = raw.split('\n').pop() || raw;
    try {
      const parsed = JSON.parse(lastLine);
      auditCache.set(combinedHash, parsed);
      return parsed;
    } catch {
      const parsed = { error: raw.slice(0, 600) };
      auditCache.set(combinedHash, parsed);
      return parsed;
    }
  } finally {
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function parts(manifest) {
  const allSrc = files.map((f) => `${f}:\n${manifest[f] || ''}`).join('\n---\n');
  const allHash = sha(allSrc);
  return [
    { id: 'wasm-core', hash: allHash, manifest },
  ];
}

function gate(id, severity, checkKey) {
  return {
    id,
    severity,
    test: (part) => {
      if (part.id !== 'wasm-core') return null;
      const res = runAudit(part.hash, part.manifest);
      if (res.error) return res.error;
      const item = res[checkKey];
      if (!item) return `missing check result: ${checkKey}`;
      return item.ok ? null : (item.detail || `${checkKey} failed`);
    },
  };
}

export const rules = [
  gate('no-third-party-crates', 3, 'noThirdParty'),
  gate('wasm-build-zero-imports', 3, 'wasmBuild'),
  gate('wasm-no-floats-no-div', 3, 'wasmBytecode'),
  gate('parameter-rigidity-0xff', 3, 'rigidity'),
  gate('keccak-kmac-drbg-kat', 3, 'keccak'),
  gate('bitsliced-aes256gcm-wycheproof', 3, 'aesGcm'),
  gate('x25519-wycheproof', 3, 'x25519'),
  gate('fips203-mlkem1024-kat', 3, 'mlkem'),
  gate('frodokem1344-reference-kat', 3, 'frodo'),
  gate('hqc256-reference-kat', 3, 'hqc'),
  gate('fips204-mldsa87-kat', 3, 'mldsa'),
  gate('fips205-slhdsa256s-kat', 3, 'slhdsa'),
  gate('vault-envelope-and-tamper', 3, 'vault'),
  gate('wasm-memory-zeroization', 3, 'zeroize'),
  gate('dudect-constant-time', 2, 'dudect'),
  gate('native-x86-build-and-test', 2, 'native'),
  gate('wrapper-and-demo-e2e', 3, 'wrapperE2e'),
];

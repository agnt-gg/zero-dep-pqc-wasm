import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = fs.readFileSync(path.join(here, 'dist/pqc_core.wasm'));
const wasmB64 = wasmBytes.toString('base64');

// Proof counts shown in the header badge. Keep in step with proofs/VerifyAll.lean and `cargo kani`.
const LEAN_THEOREMS = 75;
const KANI_PROOFS = 30;

// Inline local League Spartan & Fira Code woff2 fonts from ../lwe-demo/src/fonts if available
let fontCss = '';
const fontsDir = path.resolve(here, '../../lwe-demo/src/fonts');
if (fs.existsSync(fontsDir)) {
  const lsPath = path.join(fontsDir, 'league-spartan.woff2');
  const fcPath = path.join(fontsDir, 'fira-code.woff2');
  if (fs.existsSync(lsPath)) {
    const b64 = fs.readFileSync(lsPath).toString('base64');
    fontCss += `@font-face{font-family:'League Spartan';font-style:normal;font-weight:600 800;font-display:swap;src:url(data:font/woff2;base64,${b64}) format('woff2');}\n`;
  }
  if (fs.existsSync(fcPath)) {
    const b64 = fs.readFileSync(fcPath).toString('base64');
    fontCss += `@font-face{font-family:'Fira Code';font-style:normal;font-weight:400 600;font-display:swap;src:url(data:font/woff2;base64,${b64}) format('woff2');}\n`;
  }
}

// Strip ESM `export ` keywords and `import.meta.url` so pqc-wasm.mjs embeds cleanly inside a classic <script>
const wrapperCode = fs
  .readFileSync(path.join(here, 'dist/pqc-wasm.mjs'), 'utf8')
  .replace(/^export\s+/gm, '')
  .replace(/\bimport\.meta\.url\b/g, "(globalThis.location ? globalThis.location.href : 'about:blank')");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verify, Don't Trust: Zero-Dependency Post-Quantum WASM Core</title>
<link rel="icon" href="data:,">
<style>
${fontCss}
:root {
  --bg: #070710;
  --surface: #0b0b17;
  --card: #10101f;
  --border: #1e2038;
  --text: #e8ecf8;
  --muted: #8b93b8;
  --green: #19ef83;
  --cyan: #12e0ff;
  --pink: #e53d8f;
  --amber: #f5b942;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(1200px 600px at 15% -10%, rgba(18,224,255,0.08), transparent 60%),
              radial-gradient(900px 500px at 85% 0%, rgba(25,239,131,0.07), transparent 55%),
              var(--bg);
  color: var(--text);
  font-family: 'Fira Code', ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
  line-height: 1.5;
  padding: 24px 18px 48px;
}
.wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }
header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 22px 24px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
h1 {
  margin: 0 0 6px;
  font-family: 'League Spartan', system-ui, sans-serif;
  font-weight: 800;
  font-size: 28px;
  letter-spacing: -0.02em;
  color: #fff;
}
.sub { color: var(--muted); font-size: 12px; max-width: 680px; }
.badges { display: flex; flex-wrap: wrap; gap: 8px; }
.badge {
  padding: 5px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--card);
  color: var(--cyan);
}
.badge.ok { border-color: rgba(25,239,131,0.4); color: var(--green); }
.badge.pink { border-color: rgba(229,61,143,0.4); color: var(--pink); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
h2 {
  margin: 0;
  font-family: 'League Spartan', system-ui, sans-serif;
  font-size: 18px;
  font-weight: 700;
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.tag {
  font-family: 'Fira Code', monospace;
  font-size: 10px;
  padding: 2px 7px;
  border-radius: 6px;
  background: rgba(18,224,255,0.1);
  color: var(--cyan);
  border: 1px solid rgba(18,224,255,0.25);
}
.pillars { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }
.pillar {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px 11px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 11px;
}
.pillar .st { font-weight: 600; color: var(--green); }
label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
textarea, input, select {
  width: 100%;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  font-family: inherit;
  font-size: 12px;
  padding: 9px 11px;
}
textarea { resize: vertical; min-height: 64px; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
button {
  background: linear-gradient(135deg, rgba(25,239,131,0.16), rgba(18,224,255,0.14));
  border: 1px solid rgba(25,239,131,0.45);
  color: var(--green);
  font-family: inherit;
  font-size: 12px;
  font-weight: 600;
  padding: 8px 13px;
  border-radius: 8px;
  cursor: pointer;
}
button:hover { background: rgba(25,239,131,0.24); }
button.secondary {
  background: var(--card);
  border-color: var(--border);
  color: var(--cyan);
}
button.danger {
  background: rgba(229,61,143,0.12);
  border-color: rgba(229,61,143,0.45);
  color: var(--pink);
}
button:disabled { opacity: 0.45; cursor: not-allowed; }
.out {
  background: #06060d;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 220px;
  overflow: auto;
  color: #cfd6f4;
}
.ok-txt { color: var(--green); }
.err-txt { color: var(--pink); }
.cyan-txt { color: var(--cyan); }
.kv { display: flex; flex-wrap: wrap; gap: 14px; font-size: 11px; color: var(--muted); }
.kv b { color: var(--text); }
.amap { width: 100%; border-collapse: collapse; font-size: 11.5px; }
.amap th, .amap td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
.amap th { color: var(--muted); font-weight: 600; }
.amap td:first-child { color: var(--cyan); font-weight: 600; }
.amap b { color: var(--green); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Verify, Don't Trust</h1>
      <div class="sub">Post-quantum cryptography with no single point of trust. From-scratch <code>#![no_std]</code> Rust compiled to one freestanding <code>pqc_core.wasm</code>: zero third-party crates, zero <code>crypto.subtle</code>, zero host imports. Every constant is re-derived in front of you, and the conservative suites stay secure even if structured lattices or elliptic curves fall. This page makes no network requests.</div>
    </div>
    <div class="badges">
      <span class="badge ok" id="b-size">WASM ${(wasmBytes.length / 1024).toFixed(1)} KB</span>
      <span class="badge ok" id="b-imp">0 Host Imports</span>
      <span class="badge ok">${LEAN_THEOREMS} Lean 4 &middot; ${KANI_PROOFS} Kani Proofs</span>
      <span class="badge" id="b-rig">Rigidity: checking…</span>
      <span class="badge pink">Interop: FIPS 203 / 204 / 205 &middot; ISO FrodoKEM &middot; NIST HQC-5</span>
    </div>
  </header>

  <section id="rigidity">
    <h2>Nothing-Up-My-Sleeve Parameter Rigidity Audit <span class="tag">RECOMPUTED LIVE IN WASM</span></h2>
    <div class="sub" style="max-width:none">Each constant below is recomputed from its defining formula inside the module on load, then compared with the value the code uses. A constant that cannot be explained cannot hide here.</div>
    <div class="pillars" id="pillars"></div>
  </section>

  <section id="assumptions">
    <h2>What Has To Break <span class="tag">ASSUMPTION MAP</span></h2>
    <div class="sub" style="max-width:none">Standards are used here as interoperability targets with public test vectors, not as an appeal to authority. Pick the suite whose failure condition you are comfortable with.</div>
    <table class="amap">
      <thead><tr><th>Suite</th><th>Key establishment</th><th>Confidentiality fails only if</th><th>Public key / KEM ciphertext</th></tr></thead>
      <tbody>
        <tr><td>1</td><td>ML-KEM-1024</td><td>Module-LWE (structured lattice) is broken</td><td>1,568 B / 1,568 B</td></tr>
        <tr><td>2</td><td>X25519 + ML-KEM-1024</td><td>X25519 <b>and</b> Module-LWE are both broken</td><td>1,600 B / 1,600 B</td></tr>
        <tr><td>3</td><td>X25519 + ML-KEM-1024 + FrodoKEM-1344</td><td>X25519 <b>and</b> ML-KEM-1024 <b>and</b> FrodoKEM-1344 are all broken</td><td>23,120 B / 23,296 B</td></tr>
        <tr><td>4</td><td>FrodoKEM-1344</td><td>Plain LWE (no ring, no module structure) is broken</td><td>21,520 B / 21,696 B</td></tr>
        <tr><td>5</td><td>X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5</td><td>Elliptic curves <b>and</b> structured lattices <b>and</b> plain LWE <b>and</b> code-based QCSD are all broken</td><td>30,357 B / 37,717 B</td></tr>
        <tr><td>6</td><td>HQC-5 (NIST Round 4 v5.1.0)</td><td>Code-based QCSD (zero lattices, zero elliptic curves) is broken</td><td>7,237 B / 14,421 B</td></tr>
      </tbody>
    </table>
    <div class="sub" style="max-width:none">Four independent hard-problem families: Suite 5 combines elliptic curves (X25519), structured lattices (ML-KEM-1024), unstructured plain LWE (FrodoKEM-1344), and code-based Quasi-Cyclic Syndrome Decoding (HQC-5). Suite 6 removes lattices and elliptic curves completely. All suites rely on Keccak (SHAKE, KMAC256) and AES-256-GCM. Signatures likewise span two independent families: ML-DSA-87 (Module-LWE) and SLH-DSA-SHAKE-256s (hash functions only).</div>
  </section>

  <div class="grid">
    <section id="vault">
      <h2>Post-Quantum Authenticated Vault <span class="tag">BITSLICED AES-256-GCM + KMAC256</span></h2>
      <div class="row">
        <div style="flex:1;min-width:200px">
          <label for="suite">Cipher Suite</label>
          <select id="suite">
            <option value="5">5 &middot; Quad hybrid (4 families): X25519 + ML-KEM + FrodoKEM + HQC-5</option>
            <option value="3">3 &middot; Triple hybrid: X25519 + ML-KEM-1024 + FrodoKEM-1344</option>
            <option value="2">2 &middot; Hybrid: X25519 + ML-KEM-1024</option>
            <option value="6">6 &middot; HQC-5 only (code-based; no lattices, no curves)</option>
            <option value="4">4 &middot; FrodoKEM-1344 only (no rings, no curves)</option>
            <option value="1">1 &middot; ML-KEM-1024 only (no curves)</option>
          </select>
        </div>
        <div style="flex:1;min-width:160px">
          <label for="aad">Authenticated Context (AAD)</label>
          <input id="aad" value="context:demo-vault">
        </div>
      </div>
      <div>
        <label for="msg">Secret Plaintext</label>
        <textarea id="msg">Sealed with no external libraries and no platform crypto. Check every constant yourself.</textarea>
      </div>
      <div class="row">
        <button id="btn-seal">Keygen &amp; Seal in WASM</button>
        <button id="btn-open" class="secondary" disabled>Open &amp; Verify</button>
        <button id="btn-tamper-ct" class="danger" disabled>Flip Ciphertext Bit</button>
        <button id="btn-tamper-commit" class="danger" disabled>Flip Key-Commit Bit</button>
        <button id="btn-tamper-aad" class="danger" disabled>Wrong AAD</button>
      </div>
      <div class="out" id="vault-out">Click "Keygen &amp; Seal in WASM" to run a full keygen, KEM encapsulation, bitsliced AES-256-GCM encryption, and 256-bit KMAC256 key-commitment seal.</div>
    </section>

    <section id="sigs">
      <h2>Dual-Family Post-Quantum Signatures <span class="tag">ML-DSA-87 + SLH-DSA-SHAKE-256s</span></h2>
      <div>
        <label for="sig-msg">Document to Sign</label>
        <textarea id="sig-msg">Signed under both Module-LWE (FIPS 204 ML-DSA-87) and pure Keccak hash trees (FIPS 205 SLH-DSA-SHAKE-256s).</textarea>
      </div>
      <div class="row">
        <button id="btn-mldsa">Sign &amp; Verify ML-DSA-87 (~3 ms)</button>
        <button id="btn-slhdsa" class="secondary">Sign &amp; Verify SLH-DSA-256s (Hash-Only, ~1.5 s)</button>
        <button id="btn-sig-tamper" class="danger" disabled>Tamper Signature</button>
      </div>
      <div class="out" id="sig-out">ML-DSA-87 derives a fresh public matrix per key from SHAKE128. SLH-DSA-SHAKE-256s uses no polynomials and no elliptic curves: its security rests on SHAKE256 alone, so it stands even if every lattice assumption fails.</div>
    </section>
  </div>

  <section id="bench">
    <h2>Live In-Browser WASM Benchmark &amp; Linear-Memory Zeroization Canary <span class="tag">VOLATILE WIPE</span></h2>
    <div class="row">
      <button id="btn-bench">Run Benchmark + Memory Zeroization Scan</button>
    </div>
    <div class="out" id="bench-out">Measures real in-browser freestanding WASM latency (ML-KEM-1024, FrodoKEM-1344, HQC-5, Suite 3 &amp; Suite 5 vaults, bitsliced AES-256-GCM, ML-DSA-87) and scans the entire WASM linear memory after decapsulation to confirm 0 surviving secret bytes.</div>
  </section>
</div>

<script>
const WASM_B64 = "${wasmB64}";
${wrapperCode}

(async () => {
  const pqc = await loadPqcWasm(decodeBase64(WASM_B64));
  const rig = pqc.verifyParameterRigidity();
  document.getElementById('b-imp').textContent = pqc.hostImportsCount + ' Host Imports';
  document.getElementById('b-rig').textContent = 'Rigidity ' + rig.hex + (rig.ok ? ' PASS' : ' FAIL');
  document.getElementById('b-rig').className = 'badge ' + (rig.ok ? 'ok' : 'pink');

  const pillarRows = [
    ['Keccak-f[1600] 24 RCs (LFSR)', rig.pillars.keccakLfsr],
    ['Boyar-Peralta AES S-Box (256/256 GF256)', rig.pillars.bitslicedAesSbox],
    ['Curve25519 Rigid A=486662 (No NIST-P)', rig.pillars.curve25519RigidA],
    ['ML-KEM-1024 128 Zetas (17^br7 mod 3329)', rig.pillars.mlkem1024NttZetas],
    ['ML-DSA-87 256 Zetas (1753^br8 mod q)', rig.pillars.mldsa87NttZetas],
    ['SLH-DSA-SHAKE-256s (Hash-Only, 0 Poly/EC)', rig.pillars.slhdsa256sHashOnly],
    ['FrodoKEM-1344 (Plain LWE, CDF + Decode Margin)', rig.pillars.frodokem1344UnstructuredLwe],
    ['HQC-5 (Code-Based QCSD, GF256 + RS + RM)', rig.pillars.hqc256CodeBased],
  ];
  const SUITE_LABELS = {
    1: 'ML-KEM-1024 only',
    2: 'Hybrid X25519 + ML-KEM-1024',
    3: 'Triple hybrid X25519 + ML-KEM-1024 + FrodoKEM-1344',
    4: 'FrodoKEM-1344 only (plain LWE)',
    5: 'Quad hybrid X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5',
    6: 'HQC-5 only (code-based QCSD)',
  };
  document.getElementById('pillars').innerHTML = pillarRows
    .map(([label, ok]) => '<div class="pillar"><span>' + label + '</span><span class="st">' + (ok ? 'VERIFIED' : 'FAIL') + '</span></div>')
    .join('');

  // Vault state
  let lastVault = null;
  const vaultOut = document.getElementById('vault-out');
  const setVaultBtns = (on) => {
    ['btn-open', 'btn-tamper-ct', 'btn-tamper-commit', 'btn-tamper-aad'].forEach((id) => {
      document.getElementById(id).disabled = !on;
    });
  };

  document.getElementById('btn-seal').onclick = () => {
    const suite = Number(document.getElementById('suite').value);
    const aad = document.getElementById('aad').value;
    const msg = document.getElementById('msg').value;
    const t0 = performance.now();
    const kp = pqc.keygen(suite);
    const kemBytes = suiteParams(suite).ctBytes;
    const t1 = performance.now();
    const env = pqc.vaultSeal(msg, kp.publicKey, { suite, aad });
    const t2 = performance.now();
    lastVault = { suite, aad, kp, env };
    setVaultBtns(true);
    vaultOut.innerHTML =
      '<span class="ok-txt">SEALED IN WASM</span> (' + SUITE_LABELS[suite] + ')\\n' +
      'KeyGen: <b>' + (t1 - t0).toFixed(2) + ' ms</b> · Seal (KEM + KMAC256 + Bitsliced AES-256-GCM + Key-Commit): <b>' + (t2 - t1).toFixed(2) + ' ms</b>\\n' +
      'Public key: ' + kp.publicKey.length + ' B · Envelope: ' + env.length + ' B (Header 8B + KEM ' + kemBytes + 'B + CT + GCM Tag 16B + KMAC Commit 32B)\\n' +
      'Envelope hex (first 96B): ' + bytesToHex(env.subarray(0, 96)) + '…';
  };

  document.getElementById('btn-open').onclick = () => {
    if (!lastVault) return;
    const t0 = performance.now();
    const pt = pqc.vaultOpen(lastVault.env, lastVault.kp.secretKey, { suite: lastVault.suite, aad: lastVault.aad, asString: true });
    const dt = performance.now() - t0;
    vaultOut.innerHTML = '<span class="ok-txt">AUTHENTICATED &amp; DECRYPTED (' + dt.toFixed(2) + ' ms)</span>\\nPlaintext: ' + pt;
  };

  function runTamper(label, mutate) {
    if (!lastVault) return;
    const badEnv = lastVault.env.slice();
    let aad = lastVault.aad;
    mutate(badEnv, (newAad) => { aad = newAad; });
    try {
      pqc.vaultOpen(badEnv, lastVault.kp.secretKey, { suite: lastVault.suite, aad, asString: true });
      vaultOut.innerHTML = '<span class="err-txt">UNEXPECTED PASS!</span>';
    } catch (e) {
      vaultOut.innerHTML = '<span class="ok-txt">TAMPER REJECTED (' + label + ')</span>\\n' + e.message + ' · Plaintext buffer volatile-zeroized.';
    }
  }
  document.getElementById('btn-tamper-ct').onclick = () => runTamper('1-bit KEM ciphertext flip', (e) => { e[40] ^= 1; });
  document.getElementById('btn-tamper-commit').onclick = () => runTamper('1-bit KMAC256 key-commitment flip', (e) => { e[e.length - 1] ^= 1; });
  document.getElementById('btn-tamper-aad').onclick = () => runTamper('AAD context mismatch', (_e, setAad) => { setAad('classification:tampered'); });

  // Signatures state
  let lastSig = null;
  const sigOut = document.getElementById('sig-out');
  document.getElementById('btn-mldsa').onclick = () => {
    const msg = document.getElementById('sig-msg').value;
    const t0 = performance.now();
    const kp = pqc.mldsa87Keygen();
    const t1 = performance.now();
    const sig = pqc.mldsa87Sign(kp.secretKey, msg, { ctx: 'apqw-demo' });
    const t2 = performance.now();
    const ok = pqc.mldsa87Verify(kp.publicKey, msg, sig, { ctx: 'apqw-demo' });
    const t3 = performance.now();
    lastSig = { kind: 'mldsa87', kp, msg, sig };
    document.getElementById('btn-sig-tamper').disabled = false;
    sigOut.innerHTML =
      '<span class="ok-txt">FIPS 204 ML-DSA-87 VERIFIED: ' + ok + '</span>\\n' +
      'KeyGen: ' + (t1 - t0).toFixed(2) + ' ms · Sign: ' + (t2 - t1).toFixed(2) + ' ms · Verify: ' + (t3 - t2).toFixed(2) + ' ms\\n' +
      'PK: ' + kp.publicKey.length + ' B · SK: ' + kp.secretKey.length + ' B · Sig: ' + sig.length + ' B\\n' +
      'Sig preview: ' + bytesToHex(sig.subarray(0, 64)) + '…';
  };

  document.getElementById('btn-slhdsa').onclick = () => {
    sigOut.textContent = 'Running FIPS 205 SLH-DSA-SHAKE-256s (100% pure SHAKE256 hash trees, ~500k Keccak calls)…';
    setTimeout(() => {
      const msg = document.getElementById('sig-msg').value;
      const t0 = performance.now();
      const kp = pqc.slhdsa256sKeygen();
      const t1 = performance.now();
      const sig = pqc.slhdsa256sSign(kp.secretKey, msg, { ctx: 'apqw-demo' });
      const t2 = performance.now();
      const ok = pqc.slhdsa256sVerify(kp.publicKey, msg, sig, { ctx: 'apqw-demo' });
      const t3 = performance.now();
      lastSig = { kind: 'slhdsa256s', kp, msg, sig };
      document.getElementById('btn-sig-tamper').disabled = false;
      sigOut.innerHTML =
        '<span class="ok-txt">FIPS 205 SLH-DSA-SHAKE-256s (ZERO POLYNOMIALS / ZERO CURVES) VERIFIED: ' + ok + '</span>\\n' +
        'KeyGen: ' + (t1 - t0).toFixed(1) + ' ms · Sign: ' + (t2 - t1).toFixed(1) + ' ms · Verify: ' + (t3 - t2).toFixed(2) + ' ms\\n' +
        'PK: ' + kp.publicKey.length + ' B · SK: ' + kp.secretKey.length + ' B · Sig: ' + sig.length + ' B\\n' +
        'Sig preview: ' + bytesToHex(sig.subarray(0, 64)) + '…';
    }, 30);
  };

  document.getElementById('btn-sig-tamper').onclick = () => {
    if (!lastSig) return;
    const bad = lastSig.sig.slice();
    bad[42] ^= 1;
    const ok = lastSig.kind === 'mldsa87'
      ? pqc.mldsa87Verify(lastSig.kp.publicKey, lastSig.msg, bad, { ctx: 'apqw-demo' })
      : pqc.slhdsa256sVerify(lastSig.kp.publicKey, lastSig.msg, bad, { ctx: 'apqw-demo' });
    sigOut.innerHTML = '<span class="' + (!ok ? 'ok-txt' : 'err-txt') + '">1-BIT FORGERY TEST (' + lastSig.kind.toUpperCase() + '): ' + (!ok ? 'REJECTED (false)' : 'ACCEPTED!') + '</span>';
  };

  // Benchmark + Memory Zeroization Canary
  document.getElementById('btn-bench').onclick = () => {
    const lines = [];
    const bench = (name, n, fn) => {
      for (let i = 0; i < 3; i++) fn();
      const t0 = performance.now();
      for (let i = 0; i < n; i++) fn();
      const dt = (performance.now() - t0) / n;
      lines.push(name.padEnd(38) + dt.toFixed(3).padStart(8) + ' ms  (' + Math.round(1000 / dt) + ' ops/s)');
    };

    const mkp = pqc.mlkem1024Keygen();
    const { ciphertext: mct, sharedSecret: mss } = pqc.mlkem1024Encaps(mkp.publicKey);
    const dkp = pqc.mldsa87Keygen();
    const dsig = pqc.mldsa87Sign(dkp.secretKey, 'benchmark payload');
    const aKey = pqc.randomBytes(32), aIv = pqc.randomBytes(12), aMsg = new Uint8Array(4096);

    bench('FIPS 203 ML-KEM-1024 KeyGen', 30, () => pqc.mlkem1024Keygen());
    bench('FIPS 203 ML-KEM-1024 Encaps', 30, () => pqc.mlkem1024Encaps(mkp.publicKey));
    bench('FIPS 203 ML-KEM-1024 Decaps', 30, () => pqc.mlkem1024Decaps(mct, mkp.secretKey));
    bench('Bitsliced AES-256-GCM (4 KB)', 30, () => pqc.aes256GcmEncrypt(aKey, aIv, aMsg, 'aad'));
    bench('FIPS 204 ML-DSA-87 Sign', 10, () => pqc.mldsa87Sign(dkp.secretKey, 'benchmark payload'));
    bench('FIPS 204 ML-DSA-87 Verify', 20, () => pqc.mldsa87Verify(dkp.publicKey, 'benchmark payload', dsig));

    const fkp = pqc.frodokem1344Keygen();
    const fenc = pqc.frodokem1344Encaps(fkp.publicKey);
    const tkp = pqc.tripleKeygen();
    const tenv = pqc.vaultSeal('benchmark payload', tkp.publicKey, { suite: 3, aad: 'bench' });
    bench('FrodoKEM-1344 KeyGen', 5, () => pqc.frodokem1344Keygen());
    bench('FrodoKEM-1344 Encaps', 5, () => pqc.frodokem1344Encaps(fkp.publicKey));
    bench('FrodoKEM-1344 Decaps', 5, () => pqc.frodokem1344Decaps(fenc.ciphertext, fkp.secretKey));
    bench('Suite 3 triple-hybrid Seal', 5, () => pqc.vaultSeal('benchmark payload', tkp.publicKey, { suite: 3, aad: 'bench' }));
    bench('Suite 3 triple-hybrid Open', 5, () => pqc.vaultOpen(tenv, tkp.secretKey, { suite: 3, aad: 'bench' }));

    const hkp = pqc.hqc256Keygen();
    const henc = pqc.hqc256Encaps(hkp.publicKey);
    const qkp = pqc.quadKeygen();
    const qenv = pqc.vaultSeal('benchmark payload', qkp.publicKey, { suite: 5, aad: 'bench', version: 2 });
    bench('NIST HQC-5 KeyGen', 3, () => pqc.hqc256Keygen());
    bench('NIST HQC-5 Encaps', 3, () => pqc.hqc256Encaps(hkp.publicKey));
    bench('NIST HQC-5 Decaps', 3, () => pqc.hqc256Decaps(henc.ciphertext, hkp.secretKey));
    bench('Suite 5 quad-hybrid v2 Seal', 3, () => pqc.vaultSeal('benchmark payload', qkp.publicKey, { suite: 5, aad: 'bench', version: 2 }));
    bench('Suite 5 quad-hybrid v2 Open', 3, () => pqc.vaultOpen(qenv, qkp.secretKey, { suite: 5, aad: 'bench', version: 2 }));

    // Zeroization canary: decapsulate, then scan ENTIRE WASM linear memory for shared secrets
    const ss2 = pqc.mlkem1024Decaps(mct, mkp.secretKey);
    const fss2 = pqc.frodokem1344Decaps(fenc.ciphertext, fkp.secretKey);
    const hss2 = pqc.hqc256Decaps(henc.ciphertext, hkp.secretKey);
    const match = bytesToHex(ss2) === bytesToHex(mss) && bytesToHex(fss2) === bytesToHex(fenc.sharedSecret) && bytesToHex(hss2) === bytesToHex(henc.sharedSecret);
    const mlkemLeak = pqc.scanMemoryForSecret(ss2);
    const frodoLeak = pqc.scanMemoryForSecret(fss2);
    const leakOffset = mlkemLeak !== -1 ? mlkemLeak : (frodoLeak !== -1 ? frodoLeak : pqc.scanMemoryForSecret(hss2));
    lines.push('');
    lines.push('WASM Linear Memory Zeroization Canary: ' + (match && leakOffset === -1
      ? 'PASS — 0 secret bytes found across ' + Math.round(pqc.memoryByteLength() / 1024) + ' KB linear memory'
      : 'FAIL — leaked at offset ' + leakOffset));
    document.getElementById('bench-out').textContent = lines.join('\\n');
  };
})();
</script>
</body>
</html>
`;

fs.writeFileSync(path.join(here, 'demo.html'), html);
console.log(`Built demo.html (${(Buffer.byteLength(html, 'utf8') / 1024).toFixed(1)} KB, embedded WASM ${(wasmBytes.length / 1024).toFixed(1)} KB, 0 external requests)`);

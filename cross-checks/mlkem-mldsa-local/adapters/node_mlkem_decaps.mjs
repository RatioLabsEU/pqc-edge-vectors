// A quick first pass, not a replacement for the cross-checks: runs a decapsulation file with the expanded key against
// OpenSSL (node:crypto, PKCS#8 with the expanded form) and, if its path is given, @noble/post-quantum.
// An "invalid" vector must fail on import or on decapsulation; a "valid" one must give the expected K.
// Usage: node node_mlkem_decaps.mjs <json> [ml-kem.js]
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { createPrivateKey, decapsulate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const OID = { 'ML-KEM-512': '01', 'ML-KEM-768': '02', 'ML-KEM-1024': '03' };
const NOBLE = { 'ML-KEM-512': 'ml_kem512', 'ML-KEM-768': 'ml_kem768', 'ML-KEM-1024': 'ml_kem1024' };
function tlv(tag, b) {
  const n = b.length;
  const l = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
  return Buffer.concat([Buffer.from([tag]), l, b]);
}
const doc = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const noble = process.argv[3] ? await import(pathToFileURL(process.argv[3]).href) : null;
const count = {};
const failures = [];
function note(impl, t, K) {
  const c = (count[impl] ??= { valid_ok: 0, invalid_rejected: 0, discrepancies: 0 });
  const good = t.result === 'valid' ? K === t.K : K === null;
  if (good) t.result === 'valid' ? c.valid_ok++ : c.invalid_rejected++;
  else { c.discrepancies++; failures.push(`${impl} tcId ${t.tcId}: ${t.comment} -> ${K === null ? 'REJECTS' : 'ACCEPTS'}`); }
}
for (const g of doc.testGroups) {
  for (const t of g.tests) {
    const dk = Buffer.from(t.dk, 'hex');
    const ct = Buffer.from(t.c, 'hex');
    let K = null;
    try {
      const alg = tlv(0x30, Buffer.from('0609608648016503040' + '4' + OID[g.parameterSet], 'hex'));
      const p8 = tlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'), alg, tlv(0x04, tlv(0x04, dk))]));
      K = decapsulate(createPrivateKey({ key: p8, format: 'der', type: 'pkcs8' }), ct).toString('hex');
    } catch { K = null; }
    note(`openssl ${process.versions.openssl}`, t, K);
    if (noble) {
      try { K = Buffer.from(noble[NOBLE[g.parameterSet]].decapsulate(ct, dk)).toString('hex'); } catch { K = null; }
      note('noble', t, K);
    }
  }
}
console.log(process.argv[2].split(/[\\/]/).pop(), JSON.stringify(count));
for (const f of failures) console.log('  ', f);

// A quick first pass, not a replacement for the cross-checks: runs an encapsulation file against
//  - OpenSSL, through node:crypto (import the public key and encapsulate);
//  - @noble/post-quantum, if the path of its ml-kem.js is given as second argument.
// An "invalid" vector must fail on import or on encapsulation. Usage: node node_mlkem_encaps.mjs <json> [ml-kem.js]
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { createPublicKey, encapsulate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const HEADER = {
  'ML-KEM-512': '30820332300b06096086480165030404010382032100',
  'ML-KEM-768': '308204b2300b0609608648016503040402038204a100',
  'ML-KEM-1024': '30820632300b06096086480165030404030382062100',
};
// Note: the header carries the right length, fixed; a key longer or shorter than it should be is NOT tested properly
// this way (Node ignores the extra bytes). For lengths, use the C programs.

const doc = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const noble = process.argv[3] ? await import(pathToFileURL(process.argv[3]).href) : null;
const NOBLE = { 'ML-KEM-512': 'ml_kem512', 'ML-KEM-768': 'ml_kem768', 'ML-KEM-1024': 'ml_kem1024' };

const count = {};
const failures = [];
function note(impl, t, accepted, detail) {
  const c = (count[impl] ??= { valid_ok: 0, invalid_rejected: 0, discrepancies: 0 });
  const expected = t.result === 'valid';
  if (accepted === expected && detail !== 'different') expected ? c.valid_ok++ : c.invalid_rejected++;
  else { c.discrepancies++; failures.push(`${impl} tcId ${t.tcId}: ${t.comment} -> ${accepted ? 'ACCEPTS' : 'REJECTS'} ${detail ?? ''}`); }
}

for (const g of doc.testGroups) {
  for (const t of g.tests) {
    const ek = Buffer.from(t.ek, 'hex');
    let ok;
    try {
      const der = Buffer.concat([Buffer.from(HEADER[g.parameterSet], 'hex'), ek]);
      const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
      encapsulate(key);
      ok = true;
    } catch { ok = false; }
    note(`openssl ${process.versions.openssl}`, t, ok);
    if (noble) {
      let detail;
      try {
        const r = noble[NOBLE[g.parameterSet]].encapsulate(ek, Buffer.from(t.m, 'hex'));
        ok = true;
        if (t.result === 'valid') {
          const c = Buffer.from(r.cipherText).toString('hex');
          const K = Buffer.from(r.sharedSecret).toString('hex');
          if (c !== t.c || K !== t.K) detail = 'different';
        }
      } catch { ok = false; }
      note('noble', t, ok, detail);
    }
  }
}
console.log(process.argv[2].split(/[\\/]/).pop(), JSON.stringify(count));
for (const f of failures) console.log('  ', f);

// A quick first pass, not a replacement for the cross-check through the published harness: verifies SLH-DSA
// verification files with the OpenSSL inside Node.js, through node:crypto. A key that cannot be imported, or a
// context that the library does not accept, counts as a rejection.
// Usage: node node_crypto_slhdsa_verify.mjs <json> [...]
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

for (const file of process.argv.slice(2)) {
  const doc = JSON.parse(readFileSync(file, 'utf8'));
  const c = { valid_accepted: 0, invalid_rejected: 0, discrepancies: 0 };
  const failures = [];
  for (const g of doc.testGroups) {
    let key = null;
    try { key = createPublicKey({ key: Buffer.from(g.publicKeyDer, 'hex'), format: 'der', type: 'spki' }); } catch { /* rejection */ }
    for (const t of g.tests) {
      let ok = false;
      try {
        ok = key !== null && verify(null, Buffer.from(t.msg, 'hex'), { key, context: Buffer.from(t.ctx ?? '', 'hex') }, Buffer.from(t.sig, 'hex'));
      } catch { ok = false; }
      if (ok === (t.result === 'valid')) ok ? c.valid_accepted++ : c.invalid_rejected++;
      else { c.discrepancies++; failures.push(`tcId ${t.tcId}: ${t.comment} -> ${ok ? 'ACCEPTS' : 'REJECTS'}`); }
    }
  }
  console.log(file.split(/[\\/]/).pop(), `openssl ${process.versions.openssl}`, JSON.stringify(c));
  for (const f of failures) console.log('  ', f);
}

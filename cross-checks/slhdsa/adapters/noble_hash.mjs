// Family E7 (pre-hash: HashML-DSA and HashSLH-DSA) with @noble/post-quantum.
// Usage:  node noble_hash.mjs <node_modules directory with @noble/post-quantum and @noble/hashes> <file.json> ...
// "valid" must be accepted (or give the same signature), "invalid" must be rejected; "acceptable" is counted apart:
// accepted, rejected or refused by the library (noble refuses to use hashes weaker than the parameter set).
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [root, ...files] = process.argv.slice(2);
const imp = (p) => import(pathToFileURL(join(root, '@noble', p)).href);
const pq = JSON.parse(readFileSync(join(root, '@noble/post-quantum/package.json'), 'utf8')).version;
const sha2 = await imp('hashes/sha2.js');
const sha3 = await imp('hashes/sha3.js');
const mldsa = await imp('post-quantum/ml-dsa.js');
const slh = await imp('post-quantum/slh-dsa.js');
const HASH = {
  'SHA2-224': sha2.sha224, 'SHA2-256': sha2.sha256, 'SHA2-384': sha2.sha384, 'SHA2-512': sha2.sha512,
  'SHA2-512/224': sha2.sha512_224, 'SHA2-512/256': sha2.sha512_256, 'SHA3-224': sha3.sha3_224,
  'SHA3-256': sha3.sha3_256, 'SHA3-384': sha3.sha3_384, 'SHA3-512': sha3.sha3_512,
  'SHAKE-128': sha3.shake128_32, 'SHAKE-256': sha3.shake256_64,
};
const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const scheme = (alg) => alg.startsWith('ML-DSA')
  ? mldsa['ml_dsa' + alg.slice(7)]
  : slh['slh_dsa_' + alg.slice(8).toLowerCase().replace('-', '_')];

for (const f of files) {
  const d = JSON.parse(readFileSync(f, 'utf8'));
  const base = scheme(d.algorithm);
  const signing = d.schema.includes('sign');
  const c = { pass: 0, bad: 0, accAccepts: 0, accRejects: 0, accRefuses: 0, noHash: 0 };
  const bad = [];
  for (const g of d.testGroups) {
    const h = HASH[g.hashAlg];
    if (!h) { c.noHash += g.tests.length; continue; }
    let sk = null;
    if (signing) sk = g.privateSeed ? base.keygen(hex(g.privateSeed)).secretKey : hex(g.privateKey);
    for (const t of g.tests) {
      let r;
      try {
        const s = base.prehash(h);
        if (signing) {
          const sig = s.sign(hex(t.msg), sk, { context: hex(t.ctx), extraEntropy: false });
          r = t.sig !== '' && Buffer.from(sig).toString('hex') === t.sig ? 'accepts' : 'differs';
        } else {
          r = s.verify(hex(t.sig), hex(t.msg), hex(g.publicKey), { context: hex(t.ctx) }) ? 'accepts' : 'rejects';
        }
      } catch (e) { r = 'refuses'; }
      if (t.result === 'acceptable') c[r === 'accepts' ? 'accAccepts' : r === 'refuses' ? 'accRefuses' : 'accRejects']++;
      else if ((t.result === 'valid') === (r === 'accepts')) c.pass++;
      else { c.bad++; bad.push(`${t.tcId} (${g.hashAlg}, ${t.result}, ${r}) ${t.comment}`); }
    }
  }
  console.log(`noble ${pq} ${d.algorithm} ${signing ? 'signing' : 'verification'}: pass=${c.pass} DISCREPANCIES=${c.bad}` +
    ` | acceptable: accepts=${c.accAccepts} rejects=${c.accRejects} refuses=${c.accRefuses}` +
    (c.noHash ? ` | without that function=${c.noHash}` : ''));
  for (const m of bad) console.log('   ' + m);
}

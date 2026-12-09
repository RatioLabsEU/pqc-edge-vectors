// E14 adapter for the X-Wing of @noble/post-quantum (hybrid.js, ml_kem768_x25519). An exception is reported as ERR.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import { readFileSync } from 'node:fs';
import { ml_kem768_x25519 as XW } from '@noble/post-quantum/hybrid.js';
const unhex = (s) => (s === '-' ? new Uint8Array(0) : Uint8Array.from(Buffer.from(s, 'hex')));
const hex = (b) => Buffer.from(b).toString('hex');
for (const line of readFileSync(process.argv[2], 'ascii').split('\n')) {
  const t = line.trim().split(/\s+/);
  if (t.length < 6) continue;
  let out;
  try {
    if (t[0] === 'D') {
      const { secretKey } = XW.keygen(unhex(t[3]));
      out = hex(XW.decapsulate(unhex(t[4]), secretKey));
    } else {
      const r = XW.encapsulate(unhex(t[3]), unhex(t[4]));
      out = hex(r.cipherText) + ':' + hex(r.sharedSecret);
    }
  } catch (e) {
    out = 'ERR:' + String(e.message || e).replace(/\s+/g, '_').slice(0, 60);
  }
  console.log(t[0], t[1], out);
}

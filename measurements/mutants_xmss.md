# E15 · faults injected into XMSS and XMSS^MT verification

Output of `python3 -B measurements/mutants_xmss.py vectors <botan>/src/tests/data/pubkey 8`. PB = Botan's public data
(XMSS only); E15 = ours, without the "acceptable" ones. Each cell: accepts invalid / rejects valid / breaks.

| Mutant | Fault it models | PB | E15 | Detected by | E15 classes that detect it |
|---|---|---|---|---|---|
| reference without a fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | control correct | - |
| n-byte padding in the 192-bit sets | [R-XMSS-01 · Bouncy Castle commit f7ec83d450, real defect] toByte(i, 24) instead of toByte(i, 4): Bouncy Castle 1.87 and earlier | 0/18/0 | 0/34/0 | both | valid (34) |
| signature with bytes after it | does not check the length: uses the start of the signature | 36/0/0 | 0/0/0 | PB only | - |
| signature with bytes before it | uses the end of the signature | 36/0/0 | 0/0/0 | PB only | - |
| index masked to h bits | reduces the index instead of rejecting it; the message digest uses it whole | 0/0/0 | 4/0/0 | E15 only | LeafIndexAlias (4) |
| index split into leaf and tree | XMSS as one-layer XMSS^MT, without the range check: the reference implementation, liboqs and wolfSSL | 0/0/0 | 4/0/0 | E15 only | LeafIndexAlias (4) |
| checksum not shifted | lenient: also accepts the checksum without the shift of Algorithm 5 | 0/0/0 | 8/0/0 | E15 only | Checksum (8) |
| no checksum | lenient: also accepts the checksum chains at zero | 0/0/0 | 8/0/0 | E15 only | Checksum (8) |
| root without the last byte | the root comparison ends one byte early | 0/0/0 | 0/0/0 | NONE | - |
| root without the first byte | the comparison starts at byte 1 | 0/0/0 | 0/0/0 | NONE | - |
| root: only 8 bytes | memcmp with the size of a pointer | 0/0/0 | 0/0/0 | NONE | - |
| message as a C string | the message is cut at the first zero byte | 0/21/0 | 8/0/0 | both | ModifiedMessage (8) |
| accepts the other scheme | lenient: with the same identifier it also tries XMSS^MT (or XMSS) | 0/0/0 | 2/0/0 | E15 only | SchemeConfusion (2) |

Vectors per collection: PB 399, E15 298
Mutants: 12. PB only: 2; E15 only: 5; both: 2; none: 3

# The format and the schemas, checked with Wycheproof's own tool

`run_vectorgen_checks.sh` copies the 130 vector files of this repository and the schemas of `schemas/` into a clone of
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit `c0cfeee06548`, and runs the two checks that
Wycheproof applies to every pull request (its `doc/vectorgen.md`):

- `vectorgen fmt --check`: each file is in Wycheproof's canonical format;
- `vectorgen lint`: each file is valid against the schema it names.

## Usage

```
bash run_vectorgen_checks.sh
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Needs `git` and Go 1.27 or later. A few seconds once Go
has built the tool.

## Our run

[`logs/run_vectorgen_checks.log`](logs/run_vectorgen_checks.log), 23 December 2026: the 130 files are in the canonical
format, and the 489 files (359 of Wycheproof and our 130) are valid against their schemas.

No file of this repository has the name of a Wycheproof file. These checks say nothing about the content of the
vectors: that is what the other directories of `cross-checks/` are for.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

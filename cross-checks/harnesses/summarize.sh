#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Summary of the logs of run_harness.sh: the implementations and variants, what does not build, and every line with a
# count other than zero.
# Usage:  bash summarize.sh <log> [<log> ...]       e.g.  bash summarize.sh "$WORK"/harnesses/logs/*.log
for f in "$@"; do echo "=== $f"
  grep -E 'INVALID ACCEPTED=[1-9]|(fails|FAILED|rejected|REJECTED)=[1-9]|does not build|fatal error|in the rest|^== |^#### |missing:' "$f" | grep -v '^      ' | cut -c1-200
done

#!/usr/bin/env bash
# Pushed into and run inside a single scanned container by
# 30-enrich-findings.sh. Prints one installed package name per line: every
# package that owns a file currently loaded into a running process's memory
# (its executable itself, or a shared library mapped into it).
#
# This is a coarse, best-effort proxy for "reachable" — not true call-graph
# reachability (which needs source-level analysis per language/ecosystem and
# doesn't apply to a filesystem scan of OS packages at all). It answers a
# narrower, still useful question: is this package's code loaded into a
# process running *right now*, or just sitting on disk unused. See
# docs/DEPLOYMENT.md's "Note on residual-risk enrichment" for the full
# rationale and its limits.
# Deliberately not "set -e": dpkg -S is *expected* to fail for plenty of
# loaded paths (deleted/replaced binaries, files owned by no package,
# kernel-thread /proc entries with no maps at all) — those are normal,
# skippable misses, not fatal errors this script should abort on.
set -u

for p in /proc/[0-9]*; do
    [ -r "$p/maps" ] || continue
    readlink -f "$p/exe" 2>/dev/null
    awk '{print $6}' "$p/maps" 2>/dev/null | grep '^/'
done | sort -u | while read -r f; do
    [ -f "$f" ] || continue
    dpkg -S "$f" 2>/dev/null | cut -d: -f1
done | sort -u

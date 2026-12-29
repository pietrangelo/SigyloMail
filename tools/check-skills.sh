#!/bin/sh
# Controlla che le skill dicano il vero: struttura e link, poi compila e testa gli esempi.
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

rustc --edition 2024 -D warnings --test tools/skill_drift.rs -o "$out/drift"
"$out/drift" --quiet

for example in .claude/skills/*/examples/*.rs; do
    rustc --edition 2024 -D warnings --test "$example" -o "$out/example"
    "$out/example" --quiet
done

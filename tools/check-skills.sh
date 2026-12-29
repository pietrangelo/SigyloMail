#!/bin/sh
# Checks that the skills tell the truth: structure and links, then compiles and tests the examples.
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

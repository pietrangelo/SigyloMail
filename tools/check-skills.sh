#!/bin/sh
# Checks that the skills tell the truth: structure and links, then compiles and tests the examples.
# They are encrypted in git: a clone without the key, such as the CI, holds only ciphertext and
# cannot check them. It says so, and only when every file is ciphertext.
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

for part in .claude/private/CLAUDE.md .claude/skills/*/SKILL.md; do
    [ -f "$part" ] || { echo "check-skills: missing $part" >&2; exit 1; }
done

# Ciphertext starts with "SEC\x02". Everything else, links and empty files included, is clear.
: >"$out/locked"
: >"$out/clear"
# shellcheck disable=SC2016 # expanded by the inner shell
find .claude/private .claude/skills ! -type d -exec sh -c '
    out=$1; shift
    for file; do
        state=clear
        if [ ! -L "$file" ] && [ "$(head -c 4 "$file" | od -An -tx1 | tr -d " \n")" = 53454302 ]; then
            state=locked
        fi
        printf "%s\n" "$file" >>"$out/$state"
    done' sh "$out" {} +

if [ -s "$out/locked" ] && [ -s "$out/clear" ]; then
    echo "check-skills: some files are encrypted and some are in clear. In clear:" >&2
    cat "$out/clear" >&2
    echo "check-skills: run .claude/cc/cc unlock, and never commit the files in clear" >&2
    exit 1
fi
if [ -s "$out/locked" ]; then
    echo "check-skills: the skills are encrypted and there is no key here: their content was NOT checked."
    echo "check-skills: whoever has the key checks it, after .claude/cc/cc unlock."
    exit 0
fi

rustc --edition 2024 -D warnings --test tools/skill_drift.rs -o "$out/drift"
"$out/drift" --quiet

for example in .claude/skills/*/examples/*.rs; do
    rustc --edition 2024 -D warnings --test "$example" -o "$out/example"
    "$out/example" --quiet
done

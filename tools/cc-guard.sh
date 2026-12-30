#!/usr/bin/env bash
# Refuses instructions for an agent that are not encrypted, wherever they are staged. `cc check`
# follows .gitattributes, which a pull request can change; this looks only at the paths of the
# index, in any case, and at what is stored there.
#
# It is a heuristic. A header and bytes that are not text can be forged: only whoever has the key,
# by unlocking, proves that a file was sealed with it. The exempt files under .claude/ are public
# code and settings, whose changes are read in review.
#
#   bash tools/cc-guard.sh
set -euo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"

# CLAUDE.md is in clear, so its content is fixed here. After an intended change:
#   shasum -a 256 CLAUDE.md   (or sha256sum)
# It is not a git blob hash because that depends on the object format of the clone.
STUB_SHA256=731d49b3a9e351ce88ea77d597f1053ba4c8d5d7038643023d65f414d37379de

command -v iconv >/dev/null || { echo "cc-guard: iconv is missing" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }

bad=0
refuse() {
	printf 'cc-guard: %q: %s\n' "$1" "$2" >&2
	bad=1
}

instructions() { # whether the path is one an agent may load, in any case
	local found=1
	shopt -s nocasematch
	case /$1/ in
	*/.claude/* | */agents.md/ | */agents.override.md/ | */claude.md/ | */claude.local.md/) found=0 ;;
	esac
	shopt -u nocasematch
	return "$found"
}

stub=no
git ls-files -s -z >"$tmp/index"
while IFS= read -r -d '' entry; do
	path=${entry#*$'\t'}
	instructions "$path" || continue
	read -r mode object _ <<<"${entry%%$'\t'*}"
	case $mode in
	100644 | 100755) ;;
	*)
		refuse "$path" 'not a regular file'
		continue
		;;
	esac
	case $path in
	.claude/settings.json | .claude/cc/cc | .claude/cc/config) continue ;;
	esac
	git cat-file blob "$object" >"$tmp/blob"
	if [ "$path" = CLAUDE.md ]; then
		stub=yes
		[ "$(sha256 <"$tmp/blob")" = "$STUB_SHA256" ] || refuse "$path" 'not the stub pinned in tools/cc-guard.sh'
	elif [ "$(head -c 4 "$tmp/blob" | od -An -tx1 | tr -d ' \n')" != 53454302 ]; then
		refuse "$path" 'in clear'
	else
		# Sealed bytes are not valid UTF-8, except by a negligible chance. No bytes at all are.
		tail -c +5 "$tmp/blob" >"$tmp/body"
		if iconv -f UTF-8 -t UTF-8 "$tmp/body" >/dev/null 2>&1; then refuse "$path" 'text or nothing after the header'; fi
	fi
done <"$tmp/index"
[ "$stub" = yes ] || refuse CLAUDE.md 'missing'

[ "$bad" = 0 ] || exit 1
echo 'cc-guard: no instructions in clear outside the pinned stub'

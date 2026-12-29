#!/usr/bin/env bash
# Regenerates traces/<model>/*.itf.json from the `trace` lines of the plans,
# for the tests that replay them against the Rust code. The same quint, seed
# and backend write the same bytes. Run ./check.sh first: it validates the plans.
#   ./gen_traces.sh [model...]              every *.plan by default
set -euo pipefail
cd "$(dirname "$0")"
QUINT=${QUINT:-./node_modules/.bin/quint}   # npm ci --ignore-scripts first
BACKEND=${QUINT_BACKEND:-typescript}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

die() { echo "  FAIL  $1" >&2; exit 1; }

# Drops the date and time, checks how the trace ended, writes one state per line.
normalise() { # raw-file wanted-status out-file
  # shellcheck disable=SC2016  # JavaScript, not shell
  node -e '
    const fs = require("fs"), [raw, wanted, out] = process.argv.slice(1);
    const { "#meta": meta, states, ...rest } = JSON.parse(fs.readFileSync(raw, "utf8"));
    if (meta.status !== wanted || states.length === 0) process.exit(1);
    delete meta.timestamp; delete meta.description;
    const head = JSON.stringify({ "#meta": meta, ...rest }).slice(0, -1);
    fs.writeFileSync(out, `${head},"states":[\n${states.map((s) => JSON.stringify(s)).join(",\n")}\n]}\n`);
  ' "$@"
}

generate() { # model plan-line
  local kind name main step goal options option steps=${STEPS:-60} samples=5000 seed=${SEED:-7} wanted=violation
  read -r kind name main step goal options <<<"$2"
  for option in $options; do
    case $option in
      steps=*) steps=${option#*=} ;;
      samples=*) samples=${option#*=} ;;
      *) die "$2: unknown option $option" ;;
    esac
  done
  case $goal in
    W_*) goal=--invariant=$goal ;;
    seed=*) seed=${goal#*=} goal=--no-invariant samples=1 wanted=ok ;;
    *) die "$2: neither a scenario nor a seed" ;;
  esac
  # quint exits 1 when it reaches the scenario: the status in the file decides.
  "$QUINT" run --mbt --backend="$BACKEND" --main="$main" --step="$step" "$goal" --seed="$seed" \
    --max-samples="$samples" --max-steps="$steps" --out-itf="$tmp/raw" "$1.qnt" >"$tmp/log" 2>&1 || true
  [ -s "$tmp/raw" ] || { tail -n 5 "$tmp/log" >&2; die "$2: no trace"; }
  normalise "$tmp/raw" "$wanted" "$tmp/$1/$name.itf.json" || die "$2: did not end in $wanted"
  rm "$tmp/raw"
  echo "  $kind  $1/$name"
}

if [ $# = 0 ]; then
  for plan in *.plan; do set -- "$@" "${plan%.plan}"; done
fi
for model in "$@"; do
  [ -f "$model.plan" ] || die "missing file $model.plan"
  mkdir "$tmp/$model"
  while read -r line || [ -n "$line" ]; do
    line=${line%%#*}
    if [[ $line =~ ^trace[[:blank:]] ]]; then generate "$model" "$line"; fi
  done <"$model.plan"
  # Replaced only when every trace of the model is there; stale ones go.
  rm -rf "traces/${model:?}"
  if [ -n "$(ls "$tmp/$model")" ]; then mkdir -p traces; mv "$tmp/$model" "traces/$model"; fi
done

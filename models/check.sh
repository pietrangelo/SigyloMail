#!/usr/bin/env bash
# Checks the Quint models against their plans: types, properties, scenarios
# (so no property holds vacuously), declared limits and mutants (so every
# property can fail). Whatever cannot be run or read is a FAIL.
#   ./check.sh [--verify] [model...]        every *.plan by default
# --verify also runs the `verify` lines with Apalache (needs a JVM); without
# it, and for `trace` lines, only the names are checked.
# Environment: QUINT_BACKEND, SAMPLES (for every `holds` line, whatever the plan
# says), HUNT (samples to look for a violation), STEPS, SEED, JOBS,
# APALACHE_ENDPOINT.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
QUINT=${QUINT:-./node_modules/.bin/quint}   # npm ci --ignore-scripts first
BACKEND=${QUINT_BACKEND:-typescript}
SAMPLES=${SAMPLES:-} HUNT=${HUNT:-5000} STEPS=${STEPS:-60} SEED=${SEED:-7}
JOBS=${JOBS:-$(nproc)}
APALACHE_ENDPOINT=${APALACHE_ENDPOINT:-localhost:8822}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
verify=0 passed=0 failed=0 n=0 models=() pids=()

pass() { echo "  pass  $1"; }
fail() { echo "  FAIL  $1"; }

simulate() { # log file main step invariant-option samples steps -> ok | stuck | violation | error
  local rc=0
  "$QUINT" run --backend="$BACKEND" --seed="$SEED" --main="$3" --step="$4" "$5" \
    --max-samples="$6" --max-steps="$7" "$2" >"$1" 2>&1 || rc=$?
  if [ $rc = 0 ] && grep -q '^\[ok\]' "$1"; then
    # Traces of one state: the step was never enabled, so nothing was checked.
    if grep -q 'max=1,' "$1"; then echo stuck; else echo ok; fi
  elif [ $rc = 1 ] && grep -q '^\[violation\]' "$1"; then echo violation
  else echo error; fi
}

judge() { # label wanted got log
  if [ "$2" = "$3" ] || { [ "$2" = any ] && [ "$3" != error ]; }; then pass "$1"
  else fail "$1: expected $2, got $3"; [ "$3" != error ] || tail -n 5 "$4" | sed 's/^/        /'; fi
}

check() { # label wanted file main step[,step...] invariant-option samples steps
  local got='' out step samples=$7 log
  log=$(mktemp "$tmp/log.XXXXXX")
  for step in ${5//,/ }; do
    out=$(simulate "$log" "$3" "$4" "$step" "$6" "$samples" "$8")
    if [ "$out" = error ]; then got=error; break; fi
    # After a hit, the other steps run once, only to check that they exist.
    if [ "$got" != violation ]; then got=$out; fi
    if [ "$got" = violation ]; then samples=1; fi
  done
  judge "$1" "$2" "$got" "$log"
}

typecheck() { # file
  local out
  if out=$("$QUINT" typecheck "$1" 2>&1); then pass "typecheck $1"
  else fail "typecheck $1"; tail -n 5 <<<"$out" | sed 's/^/        /'; fi
}

apalache() { # label file main invariant depth
  local got=error log="$tmp/apalache"
  if "$QUINT" verify --server-endpoint="$APALACHE_ENDPOINT" --main="$3" --invariant="$4" \
    --max-steps="$5" "$2" >"$log" 2>&1 && grep -q '^\[ok\]' "$log"; then got=ok
  elif grep -q '^\[violation\]' "$log"; then got=violation; fi
  judge "$1" ok "$got" "$log"
}

# Each check writes its own numbered file, printed in the order of the plan.
# The file starts as a FAIL, so a check that dies is not lost.
start() { # command...
  n=$((n + 1))
  local file="$tmp/result.$n"
  fail "no result from: $*" >"$file"
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
  { "$@" >"$file.new"; mv "$file.new" "$file"; } &
  pids[n]=$!
}

report() { # model first last: prints results as they come, in the order of the plan
  local i
  echo "== $1"
  for ((i = $2; i <= $3; i++)); do
    wait "${pids[i]}"
    cat "$tmp/result.$i"
    if grep -q '^  pass  ' "$tmp/result.$i"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
  done
}

# The names listed in `val NAME = and { A, B }`. Fails if NAME is not defined so,
# or if any of its definitions is something else than a plain list of names.
members() { # model-file name
  local text lists
  text=$(sed 's|//.*||' "$1" | tr '\n' ' ')
  lists=$(grep -oE "\bval +$2 *(: *bool)? *= *and *\{[ A-Za-z0-9_,]*\}" <<<"$text") || return 1
  [ "$(wc -l <<<"$lists")" = "$(grep -oE "\bval +$2\b" <<<"$text" | wc -l)" ] || return 1
  sed 's/.*{//; s/}//' <<<"$lists" | tr -s ', ' '\n' | grep .
}

# The shapes of a plan line, options removed. Quint would also take an
# expression as an invariant: only names are allowed here.
N='[A-Za-z_][A-Za-z0-9_]*'
SHAPE="^((holds|limit) $N $N $N|reach $N $N W_$N|mutant $N $N(,$N)* $N|verify $N $N [1-9][0-9]*"
SHAPE+="|trace $N $N $N (W_$N|seed=[0-9]+))$"

check_model() { # model
  local m=$1 file want line label steps samples kind a b c d list held='' seen=' ' mutated=' ' kinds=' ' traces=' '
  for file in "$m.plan" "$m.qnt" "${m}_mutants.qnt"; do
    if [ ! -f "$file" ]; then start fail "missing file $file"; return; fi
  done
  start typecheck "$m.qnt"
  start typecheck "${m}_mutants.qnt"
  while read -r line || [ -n "$line" ]; do
    line=$(tr -s '[:blank:]' ' ' <<<"${line%%#*}"); line=${line% }
    [ -n "$line" ] || continue
    label=$line steps=$STEPS samples=''
    while [[ $line =~ ^(.*)\ (steps|samples)=([1-9][0-9]*)$ ]]; do
      line=${BASH_REMATCH[1]}
      if [ "${BASH_REMATCH[2]}" = steps ]; then steps=${BASH_REMATCH[3]}; else samples=${BASH_REMATCH[3]}; fi
    done
    if ! [[ $line =~ $SHAPE ]] || [[ "$line " =~ \ (true|false)\  ]]; then
      start fail "unreadable plan line: $label"; continue
    fi
    read -r kind a b c d <<<"$line"
    kinds+="$kind " file=$m.qnt want=violation
    case $kind in
      holds) held+="$c " want=ok samples=${SAMPLES:-${samples:-1000}} ;;
      mutant) mutated+="$c " file=${m}_mutants.qnt ;;
      verify)
        if [ $verify = 0 ]; then
          start check "$label (names only)" any "$file" "$a" step "--invariant=$b" 1 1
        else wait; start apalache "$label" "$file" "$a" "$b" "$c"; wait; fi   # one server at a time
        continue ;;
      trace)
        if [[ $traces = *" $a "* ]]; then start fail "duplicate trace $a"; fi
        traces+="$a "
        if [[ $d = seed=* ]]; then d=--no-invariant; else d=--invariant=$d; fi
        start check "$label (names only)" any "$file" "$b" "$c" "$d" 1 1
        continue ;;
    esac
    start check "$label" $want "$file" "$a" "$b" "--invariant=$c" "${samples:-$HUNT}" "$steps"
  done <"$m.plan"

  for kind in holds reach mutant; do
    [[ $kinds = *" $kind "* ]] || start fail "$m: plan has no $kind line"
  done
  # A property is covered by a mutant that targets it; a list of properties, by
  # a mutant for each member, at any depth. all_properties must be a list.
  while read -r a held <<<"$held"; [ -n "$a" ]; do
    [[ $seen != *" $a "* ]] || continue
    seen+="$a "
    if list=$(members "$m.qnt" "$a"); then held+=" ${list//$'\n'/ }"
    elif [ "$a" = all_properties ] || [[ $mutated != *" $a "* ]]; then
      start fail "$m: no mutant targets $a, and cannot read the members of $a as a plain list"
    fi
  done
}

for arg in "$@"; do
  case $arg in
    --verify) verify=1 ;;
    -*) fail "unknown option $arg"; exit 1 ;;
    *) models+=("$arg") ;;
  esac
done
if ! command -v "$QUINT" >/dev/null; then fail "quint not found at $QUINT: run npm ci --ignore-scripts"; exit 1; fi
if [ ${#models[@]} = 0 ]; then
  for plan in *.plan; do [ ! -f "$plan" ] || models+=("${plan%.plan}"); done
fi
if [ ${#models[@]} = 0 ]; then fail "no plan found"; exit 1; fi

# While the last checks of a model run, those of the next one start.
previous='' first=1 last=0
for model in "${models[@]}"; do
  check_model "$model"
  [ -z "$previous" ] || report "$previous" "$first" "$last"
  previous=$model first=$((last + 1)) last=$n
done
report "$previous" "$first" "$last"
echo "checks: $passed passed, $failed failed"
[ "$failed" = 0 ] && [ "$passed" -gt 0 ]

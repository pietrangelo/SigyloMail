#!/usr/bin/env bash
# Proves that check.sh fails closed: a sound fixture passes, and the same
# fixture with one defect fails with the message written for that defect.
#   ./check_test.sh        (npm ci --ignore-scripts first)
set -uo pipefail
cd "$(dirname "$0")" || exit 1
export QUINT=${QUINT:-$PWD/node_modules/.bin/quint}
export SAMPLES=20 HUNT=200 STEPS=10
unset SEED JOBS
fixtures=$(mktemp -d)
trap 'rm -rf "$fixtures"' EXIT
n=0
mkdir "$fixtures/results"

# Most cases repeat the checks of the sound fixture. Quint is deterministic for
# given arguments and models, so an identical call replays its output and status.
export REAL_QUINT=$QUINT CACHE=$fixtures/cache QUINT=$fixtures/quint
mkdir "$CACHE"
cat >"$QUINT" <<'SH'
#!/usr/bin/env bash
echo "$*" >>"$CACHE/calls"
case "$*" in *--out-itf*) exec "$REAL_QUINT" "$@" ;; esac
key=$CACHE/$({ printf '%s\0' "$@"; cat ./*.qnt; } | sha256sum | cut -d' ' -f1)
if [ ! -f "$key.rc" ]; then
  "$REAL_QUINT" "$@" >"$key.$$" 2>&1; rc=$?
  mv "$key.$$" "$key.out"; echo $rc >"$key.$$"; mv "$key.$$" "$key.rc"
fi
cat "$key.out"
exit "$(cat "$key.rc")"
SH
chmod +x "$QUINT"

# A counter that stops at MAX. The mutants skip the lower or the upper guard.
write_good() { # dir
  mkdir -p "$1"
  cp check.sh gen_traces.sh "$1/"
  cat >"$1/counter.qnt" <<'QNT'
module counter {
  const MAX: int
  const MUTANT: str
  var x: int
  action init = x' = 0
  action up = all { x < MAX or MUTANT == "noTop", x' = x + 1 }
  action down = all { x > 0 or MUTANT == "noFloor", x' = x - 1 }
  action step = any { up, down }
  action stuck = all { x > MAX, x' = x }
  val NonNegative = x >= 0
  val Bounded = x <= MAX
  val Below2 = x < 2
  val Below9 = x < 9
  val Crashes = [true].nth(x)
  val W_full = x != MAX
  // val all_properties = and { NotAMember }
  val all_properties: bool = and {
    NonNegative, // the floor
    Bounded,
  }
}
module counter_main { import counter(MAX = 3, MUTANT = "none").* }
QNT
  cat >"$1/counter_mutants.qnt" <<'QNT'
module m1_noFloor { import counter(MAX = 3, MUTANT = "noFloor").* from "./counter" }
module m2_noTop { import counter(MAX = 3, MUTANT = "noTop").* from "./counter" }
QNT
  cat >"$1/counter.plan" <<'PLAN'
# instance, step, name
holds  counter_main step all_properties
holds  counter_main step Bounded samples=5 steps=5
reach  counter_main step W_full        # a comment
limit  counter_main step Below2
mutant m1_noFloor up,step NonNegative
mutant m2_noTop step Bounded
verify counter_main all_properties 3
trace  full counter_main step W_full
trace  walk counter_main step seed=3 steps=4
PLAN
}

expect() { # label wanted-status wanted-text got-status output
  if [ "$2" = "$4" ] && grep -qF -- "$3" <<<"$5"; then
    echo "  pass  $1"
  else
    echo "  FAIL  $1: wanted exit $2 and '$3', got exit $4 and:"; echo "$5"
  fi
}

# The defects start from the shortest sound plan, to keep the self-test quick.
short_plan='holds counter_main step all_properties
reach counter_main step W_full
mutant m1_noFloor step NonNegative
mutant m2_noTop step Bounded'

defect() { # directory label wanted-text shell-command-run-in-the-fixture [check.sh argument...]
  local dir=$1 out rc=0
  shift
  write_good "$dir"
  echo "$short_plan" >"$dir/counter.plan"
  (cd "$dir" && eval "$3") || { echo "  FAIL  cannot prepare: $1"; return; }
  out=$("$dir/check.sh" "${@:4}" 2>&1) || rc=$?
  expect "$1" 1 "$2" "$rc" "$out"
}
# Cases run side by side, each in its own directory; they are printed in
# order at the end. A result starts as a FAIL, so a case that dies is not lost.
result() { n=$((n + 1)); file=$(printf '%s/results/%03d' "$fixtures" "$n"); }
section() { result; echo "== $1" >"$file"; }
broken() { # as defect, without the directory
  result
  echo "  FAIL  no result from: $1" >"$file"
  while [ "$(jobs -rp | wc -l)" -ge "$(nproc)" ]; do wait -n; done
  { defect "$fixtures/case.$n" "$@" >"$file.new"; mv "$file.new" "$file"; } &
}
line() { broken "$1" "$2" "echo '$3' >>counter.plan"; }              # adds a plan line
swap() { broken "$1" "$2" "sed -i 's/$3/$4/' $5 && ! grep -q '$3' $5"; } # edits a file

section "a sound model passes"
write_good "$fixtures/good"
rc=0; out=$("$fixtures/good/check.sh" 2>&1) || rc=$?
result; expect "every plan, by default" 0 "checks: 11 passed, 0 failed" "$rc" "$out" >"$file"
result; expect "SAMPLES wins over the samples of a holds line" 0 "--invariant=Bounded --max-samples=20 --max-steps=5" 0 \
  "$(cat "$CACHE/calls")" >"$file"
write_good "$fixtures/short"
echo "$short_plan" >"$fixtures/short/counter.plan"
echo "never read" >"$fixtures/short/other.plan"
rc=0; out=$("$fixtures/short/check.sh" counter 2>&1) || rc=$?
result; expect "the shortest plan, by name" 0 "checks: 6 passed, 0 failed" "$rc" "$out" >"$file"
sed -i 1p "$fixtures/short/counter.plan"
rc=0; out=$("$fixtures/short/check.sh" counter 2>&1) || rc=$?
result; expect "all_properties held on adjacent lines" 0 "checks: 7 passed, 0 failed" "$rc" "$out" >"$file"
sed -i 's/all_properties$/safety/' "$fixtures/short/counter.plan"
sed -i 's/^  val W_full/  val floor = and { NonNegative }\n  val safety = and { floor, Bounded }\n&/' "$fixtures/short/counter.qnt"
rc=0; out=$("$fixtures/short/check.sh" counter 2>&1) || rc=$?
result; expect "an aggregate of aggregates, under another name" 0 "checks: 7 passed, 0 failed" "$rc" "$out" >"$file"

section "a property, a scenario, a limit or a mutant with the wrong outcome"
line "a property that falls" "expected ok, got violation" "holds counter_main step Below2"
line "a scenario never reached" "expected violation, got ok" "reach counter_main step W_full steps=1"
line "a limit that holds" "expected violation, got ok" "limit counter_main step Bounded"
line "a mutant that survives" "expected violation, got ok" "mutant m2_noTop step NonNegative"
line "a step that is never enabled" "expected ok, got stuck" "holds counter_main stuck Bounded"

section "an error of quint is neither ok nor a violation"
line "holds, unknown instance" "got error" "holds nowhere step Bounded"
line "holds, unknown invariant" "got error" "holds counter_main step Bouned"
line "reach, unknown instance" "got error" "reach nowhere step W_full"
line "reach, unknown scenario" "got error" "reach counter_main step W_ful"
line "limit, unknown invariant" "got error" "limit counter_main step Below3"
line "mutant, unknown module" "got error" "mutant m9 step Bounded"
line "mutant, unknown invariant" "got error" "mutant m2_noTop step Bouned"
line "mutant, unknown step before a hit" "got error" "mutant m2_noTop nostep,step Bounded"
line "mutant, unknown step after a hit" "got error" "mutant m2_noTop step,nostep Bounded"
line "verify, unknown invariant, without --verify" "got error" "verify counter_main Bouned 3"
line "trace, unknown scenario" "got error" "trace t counter_main step W_ful"
line "trace, unknown step" "got error" "trace t counter_main nostep seed=1"
line "runtime error" "got error" "limit counter_main step Crashes"
swap "model that does not parse" "FAIL  typecheck counter.qnt" "var x: int" "var x int" counter.qnt
swap "mutants that do not parse" "FAIL  typecheck counter_mutants.qnt" "module m2_noTop {" "module m2_noTop" counter_mutants.qnt
QUINT=/nonexistent broken "quint not installed" "quint not found" true
QUINT=true broken "quint that says nothing" "got error" true
QUINT=false broken "quint that only fails" "got error" true

section "a plan that cannot be read"
line "unknown keyword" "unreadable plan line" "hold counter_main step Bounded"
line "missing field" "unreadable plan line" "holds counter_main Bounded"
line "extra field" "unreadable plan line" "holds counter_main step Bounded Below2"
line "bad option" "unreadable plan line" "holds counter_main step Bounded steps=0"
line "expression as invariant" "unreadable plan line" "limit counter_main step x<2"
line "constant as invariant" "unreadable plan line" "limit counter_main step false"
line "scenario without W_" "unreadable plan line" "reach counter_main step Below2"
line "trace without seed or scenario" "unreadable plan line" "trace t counter_main step Below2"
broken "two traces with one name" "duplicate trace" "for i in 1 2; do echo trace t counter_main step seed=1; done >>counter.plan"
broken "bad last line, no newline" "unreadable plan line" "printf bogus >>counter.plan"

section "a plan that checks nothing"
broken "empty plan" "plan has no holds line" ": >counter.plan"
broken "only comments" "plan has no holds line" "echo '# holds a b c' >counter.plan"
for kind in holds reach mutant; do
  broken "no $kind line" "plan has no $kind line" "sed -i '/^$kind/d' counter.plan"
done

section "missing files"
broken "no plan at all" "no plan found" "rm counter.plan"
broken "unknown model" "missing file nowhere.plan" true nowhere
broken "unknown option" "unknown option --verfy" true --verfy
broken "no model" "missing file counter.qnt" "rm counter.qnt"
broken "no mutants" "missing file counter_mutants.qnt" "rm counter_mutants.qnt"

section "every invariant can fail"
line "invariant without a mutant" "no mutant targets Below2" "holds counter_main step Below2"
broken "member of all_properties without a mutant" "no mutant targets NonNegative" "sed -i /NonNegative/d counter.plan"
broken "all_properties not defined" "cannot read the members of all_properties" \
  "sed -i '/val all_properties: bool/,/^  }/d' counter.qnt"
broken "adjacent lines do not hide the aggregate" "checks: 7 passed, 1 failed" \
  "sed -i '1p; /NonNegative/s/.*/limit counter_main step Below2/' counter.plan"
swap "all_properties not a plain list" "cannot read the members of all_properties" "    Bounded," "    x <= MAX," counter.qnt
aggregate() { # label wanted-text members: `holds` runs on `safety` instead of all_properties
  broken "$1" "$2" "sed -i 's/all_properties\$/safety/' counter.plan &&
    sed -i 's/^  val W_full/  val floor = and { NonNegative }\\n  val safety = $3\\n&/' counter.qnt"
}
aggregate "member of another aggregate without a mutant" "no mutant targets Below9" "and { floor, Bounded, Below9 }"
aggregate "another aggregate, not a plain list" "cannot read the members of safety" "and { floor, x <= MAX }"
aggregate "another aggregate, not a conjunction" "cannot read the members of safety" "NonNegative and Bounded"

section "traces"
"$fixtures/good/gen_traces.sh" >/dev/null 2>&1; rc=$?
result; expect "traces are written" "0" "full.itf.json walk.itf.json" "$rc" "$(cd "$fixtures/good/traces/counter" && echo *)" >"$file"
cp -R "$fixtures/good/traces" "$fixtures/first"
touch "$fixtures/good/traces/counter/stale.itf.json"
"$fixtures/good/gen_traces.sh" >/dev/null 2>&1
diff -r "$fixtures/first" "$fixtures/good/traces" >"$fixtures/diff"; rc=$?
result; expect "a second run writes the same bytes, and nothing stale" 0 "" "$rc" "$(cat "$fixtures/diff")" >"$file"
echo "trace never counter_main step W_full steps=1" >>"$fixtures/good/counter.plan"
rc=0; out=$("$fixtures/good/gen_traces.sh" 2>&1) || rc=$?
result; expect "a scenario never reached leaves no trace" 1 "FAIL  trace never" "$rc" "$out" >"$file"

wait
cat "$fixtures"/results/*
# Only the first line of a result counts: a failure quotes the checker's output.
passed=$(head -qn 1 "$fixtures"/results/* | grep -c '^  pass  ')
failed=$(head -qn 1 "$fixtures"/results/* | grep -c '^  FAIL  ')
echo "self-test: $passed passed, $failed failed"
[ "$failed" -eq 0 ] && [ "$passed" -gt 0 ]

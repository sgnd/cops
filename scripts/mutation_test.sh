#!/bin/sh
# Tests of the logic of mutation.sh, in a small repository of their own with a
# go, a mewt, a curl and a clock that are fakes. No file of Cops is changed and
# no test of Cops runs. CI runs it: sh scripts/mutation_test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/mutation-test.XXXXXX")
trap 'rm -rf "${T:?}"' EXIT
export FAKE="$T/fake"
repo=$T/repo
mkdir -p "$FAKE/bin" "$repo/scripts" "$repo/a"

fail() {
  echo "mutation_test: $name: $*" >&2
  sed 's/^/  | /' "$T/log" >&2
  exit 1
}

# The fake go: the word that stands in a/guard.go decides how its tests end.
cat >"$FAKE/bin/go" <<'EOF'
#!/bin/sh
if [ "$1" = -C ]; then cd "$2" && shift 2; fi
if [ "$1" = env ]; then echo "fake-$2"; exit 0; fi
echo "$HOME" >>"$FAKE/homes"
word=$(sed -n 's/^var v = //p' a/guard.go)
case $word in "SAME // SAME") word=SAME ;; *LIVE*) word=LIVE ;; esac
[ "$word" = SAME ] || { echo "$word" >>"$FAKE/tried"; echo $(($(cat "$FAKE/clock") + 40)) >"$FAKE/clock"; }
case $word in
  SAME) [ ! -f "$FAKE/breaks" ] || [ ! -s "$FAKE/tried" ] || { printf 'FAIL\texample.com/m/a\t0.1s\n'; exit 1; }
    cat "$FAKE/baseline"; exit "$(cat "$FAKE/baseline-exit")" ;;
  KILL*) printf -- '--- FAIL: TestGuard (0.00s)\nFAIL\texample.com/m/a\t0.1s\nFAIL\n'; exit 1 ;;
  PANIC) printf 'panic: mewt\nFAIL\texample.com/m/a\t0.1s\nFAIL\n'; exit 1 ;;
  LIVE*) printf 'ok\texample.com/m/a\t0.1s\n' ;;
  NOBUILD) printf 'a/guard.go:3:9: undefined: NOBUILD\nFAIL\texample.com/m/a [build failed]\n'; exit 1 ;;
  NOTOOL) printf 'a/guard.go: cannot write\nFAIL\texample.com/m/a [build failed]\n'; exit 1 ;;
  BARE) printf 'exit status 1\nFAIL\texample.com/m/a\t0.1s\nFAIL\n'; exit 1 ;;
  NOMEMORY) printf '# example.com/m/a\n/go/tool/compile: signal: killed\nFAIL\texample.com/m/a [build failed]\n'; exit 1 ;;
  ONCE)
    if [ "$(grep -c ONCE "$FAKE/tried")" = 1 ]; then printf 'signal: killed\n'; else printf -- '--- FAIL: TestGuard (0.00s)\n'; fi
    printf 'FAIL\texample.com/m/a\t0.1s\n'; exit 1 ;;
  CRASH) printf 'signal: killed\nFAIL\texample.com/m/a\t0.1s\n'; exit 1 ;;
  HANG) exit 124 ;;
  *) exit 2 ;;
esac
EOF
# The fake mewt lists the changes that the test wrote. It writes a line to its
# errors, and a log line to its output when the level of the log is not error.
cat >"$FAKE/bin/mewt" <<'EOF'
#!/bin/sh
[ "$1" = --config ] && [ -f "$2" ] || exit 9
echo "a line of the errors" >&2
grep -q "^level = 'error'$" "$2" || echo "[W] a line of the log"
case "$3 ${4:-}" in
  "mutate ") exit 0 ;;
  "print mutants") cat "$FAKE/mutants.json" ;;
  "print mutations") [ ! -f "$FAKE/no-kinds" ] || { echo "no kinds today"; exit 0; }
    echo '{"mutations":[{"slug":"IF"},{"slug":"IT"}]}' ;;
  *) exit 9 ;;
esac
EOF
cat >"$FAKE/bin/date" <<'EOF'
#!/bin/sh
cat "$FAKE/clock"
EOF
cat >"$FAKE/bin/curl" <<'EOF'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
echo "not the pinned archive" >"$2"
EOF
cat >"$FAKE/bin/cp" <<'EOF'
#!/bin/sh
case $2 in *.log) if [ -f "$FAKE/full" ]; then echo "cp: $2: No space left on device" >&2; exit 1; fi ;; esac
exec /bin/cp "$@"
EOF
chmod +x "$FAKE/bin/cp" "$FAKE/bin/go" "$FAKE/bin/mewt" "$FAKE/bin/date" "$FAKE/bin/curl"

# The two-byte letter in the comment tells an offset in bytes from one in
# characters: SAME starts at byte 24.
cp "$here/mutation.sh" "$repo/scripts/mutation.sh"
printf 'package a\n// \303\251\nvar v = SAME\n' >"$repo/a/guard.go"
echo 'package a' >"$repo/a/guard_test.go"
echo 'module example.com/m' >"$repo/go.mod"
printf '# file|package|tests\na/guard.go|a|^Test(Guard|Other)\n' >"$repo/scripts/mutation-targets.txt"
commit() {
  git -C "$repo" add -A
  git -C "$repo" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -q -m "$1"
}
git -C "$repo" init -q
commit start

# changes WORD[:KIND]...: the fake mewt will change SAME to each WORD, as a
# change of KIND or else IF.
changes() {
  for word in "$@"; do
    kind=IF
    case $word in *:*) kind=${word#*:} word=${word%:*} ;; esac
    printf '{"mutant":{"id":1,"target_id":1,"mutation_slug":"'"$kind"'","byte_offset":24,"line_offset":2,"old_text":"SAME","new_text":"%s"},"target":{}}\n' "$word"
  done | jq -s '{mutants: .}' >"$FAKE/mutants.json"
}
# fresh NAME: starts a case with nothing kept and tests that pass.
fresh() {
  name=$1
  rm -rf "${T:?}/keep" "${T:?}/out" "${T:?}/runs" "${FAKE:?}/breaks" "${FAKE:?}/full" "${FAKE:?}/no-kinds"
  printf -- '--- PASS: TestGuard (0.00s)\nPASS\n' >"$FAKE/baseline"
  echo 0 >"$FAKE/baseline-exit"
  echo 1000 >"$FAKE/clock"
}
# run EXIT [NAME=VALUE...] [-- ARGUMENT...]: runs the script and holds it to
# the exit code, and to saying that it is no pass with every code but 0 and 8.
run() {
  want=$1
  shift
  : >"$FAKE/tried"
  : >"$FAKE/homes"
  before=$(git -C "$repo" status --porcelain)
  rc=0
  settings=
  while [ $# -gt 0 ] && [ "$1" != -- ]; do
    settings="$settings $1"
    shift
  done
  [ $# -eq 0 ] || shift
  # shellcheck disable=SC2086 # no setting has a space
  env -u CI -u GITHUB_ACTIONS -u MUTATION_SLUGS -u MUTATION_TIMEOUT -u MUTATION_ACCEPTED "PATH=$FAKE/bin:$PATH" \
    "MUTATION_MEWT=$FAKE/bin/mewt" "MUTATION_KEEP=$T/keep" "MUTATION_OUT=$T/out/survivors.tsv" \
    "MUTATION_DIR=$T/runs" MUTATION_LIMIT=60 $settings sh "$repo/scripts/mutation.sh" "$@" >"$T/log" 2>&1 || rc=$?
  [ "$rc" -eq "$want" ] || fail "exit $rc, want $want"
  if [ "$want" -eq 0 ] || [ "$want" -eq 8 ]; then
    grep -q '^mutation: PASS' "$T/log" || fail "a pass does not say so"
    ! grep -q 'NOT A PASS' "$T/log" || fail "a pass says it is none"
  else
    grep -q "^mutation: NOT A PASS (exit $want)\$" "$T/log" || fail "it does not say that it is no pass"
    ! grep -q '^mutation: PASS' "$T/log" || fail "it reads as a pass"
  fi
  [ "$(git -C "$repo" status --porcelain)" = "$before" ] || fail "the checkout was changed"
  [ "$(git -C "$repo" worktree list | wc -l | tr -d ' ')" = 1 ] || fail "the copy of the source was left behind"
}
tried() { [ "$(tr '\n' ' ' <"$FAKE/tried")" = "$1" ] || fail "tried '$(tr '\n' ' ' <"$FAKE/tried")', want '$1'"; }
logs() { grep -qF -- "$1" "$T/log" || fail "the log lacks: $1"; }

fresh "every change is noticed"
changes KILL NOBUILD PANIC
run 0 -- --files a/guard.go
tried "KILL NOBUILD PANIC "
logs "a/guard.go: 3 of 3 changes: 2 killed, 0 lived, 0 accepted, 0 timed out, 0 unclear, 1 not viable; 3 of them run now"
[ ! -s "$T/out/survivors.tsv" ] || fail "the result file is not empty"
! grep -qxF "$HOME" "$FAKE/homes" || fail "the tests got the real home folder"

name="a second run takes the kept results"
run 0 -- a/guard.go
tried ""
logs "2 killed, 0 lived, 0 accepted, 0 timed out, 0 unclear, 1 not viable; 0 of them run now"

name="a kept result that is no known word is tried again"
for kept in "$T"/keep/*.txt; do
  sed 's/^1 killed$/1 kil/' "$kept" >"$T/kept"
  mv "$T/kept" "$kept"
done
run 0 -- --files a/guard.go
tried "KILL "

name="another commit ends the kept results, whatever it changes"
echo 'package a' >"$repo/a/other.go"
commit other
run 0 -- --files a/guard.go
tried "KILL NOBUILD PANIC "

name="a change that is not committed: nothing is kept or taken"
echo '// more' >>"$repo/a/other.go"
rm -rf "${T:?}/keep"
run 0 -- --files a/guard.go
logs "a tracked file has a change that is not committed"
[ -z "$(ls "$T/keep")" ] || fail "a result was kept"
git -C "$repo" checkout -q -- a/other.go
run 0 -- --files a/guard.go
tried "KILL NOBUILD PANIC "
echo '// more' >>"$repo/a/other.go"
run 0 -- --files a/guard.go
tried "KILL NOBUILD PANIC "
git -C "$repo" checkout -q -- a/other.go

name="other kinds of change end the kept results"
run 8 MUTATION_SLUGS=IF,IT -- --files a/guard.go
tried "KILL NOBUILD PANIC "
name="a pass of some kinds says that it is one"
tail -n 1 "$T/log" | grep -q '^mutation: PASS of the kinds IF,IT only: .* no evidence for a release$' || fail "its last line does not say so"
name="a kind that mewt does not know"
run 2 MUTATION_SLUGS=IF,XX -- --files a/guard.go
logs 'does not know: "XX"'
run 2 MUTATION_SLUGS=IF, -- --files a/guard.go
tried ""
name="a list of kinds that cannot be read"
: >"$FAKE/no-kinds"
run 4 MUTATION_SLUGS=IF -- --files a/guard.go
logs "its output starts with 'no kinds today', its errors with 'a line of the errors'"

fresh "a change that no test noticed"
changes KILL LIVE
run 1 -- --files a/guard.go
logs "1 killed, 1 lived, 0 accepted"
! grep -q 'accepted list' "$T/log" || fail "the log names a list that is not there"
! grep -q -e LIVE -e SAME "$T/log" || fail "the log names a change"
[ "$(cat "$T/out/survivors.tsv")" = "$(printf 'a/guard.go\t3\tIF\tlived\tSAME\tLIVE')" ] || fail "result file: $(cat "$T/out/survivors.tsv")"
name="a kept change that lived still fails"
run 1 -- --files a/guard.go
tried ""
[ "$(wc -l <"$T/out/survivors.tsv" | tr -d ' ')" = 1 ] || fail "the kept change is not in the result file"

# accept SUM NEW REASON [FILE [KIND]]: adds a line to the accepted list.
accept() { printf '%s\t%s\t3\t%s\tSAME\t%s\t%s\n' "$1" "${4:-a/guard.go}" "${5:-IF}" "$2" "$3" >>"$T/accepted.tsv"; }
sum_of() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi <"$1" | cut -d ' ' -f 1; }
sum=$(sum_of "$repo/a/guard.go")
other=$(printf '%064d' 0)
list="MUTATION_ACCEPTED=$T/accepted.tsv"

name="an accepted change, with the kept results"
: >"$T/accepted.tsv"
accept "$sum" LIVE "the same value"
run 0 "$list" -- --files a/guard.go
tried ""
logs "2 of 2 changes: 1 killed, 0 lived, 1 accepted, 0 timed out"
logs "accepted list: 1 lines, sha256 $(sum_of "$T/accepted.tsv")"
logs "accepted list: 0 lines are void, as their sha256 is not that of the file; 0 lines matched no change that lived"
[ ! -s "$T/out/survivors.tsv" ] || fail "the accepted change is in the result file"
! grep -q -e LIVE -e SAME -e 'same value' "$T/log" || fail "the log names a change"
name="the same change without the list"
run 1 -- --files a/guard.go
tried ""
name="an accepted change in a first run"
rm -rf "${T:?}/keep"
run 0 "$list" -- --files a/guard.go
tried "KILL LIVE "
run 1 -- --files a/guard.go
tried ""

name="lines that matched nothing do not fail the run, and other files do not count"
accept "$sum" KILL "a change that is killed"
accept "$sum" GONE "a change that is not made"
accept "$other" LIVE "another file" a/none.go
run 0 "$list" -- --files a/guard.go
logs "accepted list: 0 lines are void, as their sha256 is not that of the file; 2 lines matched no change that lived"
name="lines of kinds that were not tried do not count"
accept "$sum" GONE "another kind" a/guard.go IT
run 8 MUTATION_SLUGS=IF "$list" -- --files a/guard.go
logs "; 2 lines matched no change that lived"

name="a line for another sha256 is void"
: >"$T/accepted.tsv"
accept "$other" LIVE "the same value"
run 1 "$list" -- --files a/guard.go
logs "1 killed, 1 lived, 0 accepted"
logs "accepted list: 1 lines are void, as their sha256 is not that of the file; 0 lines matched no change that lived"
name="a line must match all of the change"
: >"$T/accepted.tsv"
accept "$sum" LIVE "another kind" a/guard.go IT
run 1 "$list" -- --files a/guard.go
logs "1 killed, 1 lived, 0 accepted"

name="a list that cannot be read"
run 2 "MUTATION_ACCEPTED=$T/missing.tsv" -- --files a/guard.go
run 2 "MUTATION_ACCEPTED=$T/repo" -- --files a/guard.go
for bad in "$sum	a/guard.go	3	IF	SAME	LIVE" "$sum	a/guard.go	3	IF	SAME	LIVE	" "$sum	a/guard.go	3	IF	SAME	LIVE	  " \
  "$sum	a/guard.go	x	IF	SAME	LIVE	why" "short	a/guard.go	3	IF	SAME	LIVE	why" "$sum	a/guard.go	3	IF	SAME	LIVE	why	more" ""; do
  : >"$T/accepted.tsv"
  accept "$sum" LIVE "the same value"
  printf '%s\n' "$bad" >>"$T/accepted.tsv"
  run 2 "$list" -- --files a/guard.go
  logs "line 2 of the accepted list"
  ! grep -q LIVE "$T/log" || fail "the log names a change"
  tried ""
done

fresh "an accepted text with a tab"
changes KILL 'LIVE\tx'
: >"$T/accepted.tsv"
accept "$sum" 'LIVE\tx' "the same value"
run 0 "$list" -- --files a/guard.go
logs "1 killed, 0 lived, 1 accepted"

fresh "a file whose changes are all accepted, with none killed"
changes LIVE
: >"$T/accepted.tsv"
accept "$sum" LIVE "the same value"
run 7 "$list" -- --files a/guard.go
logs "0 killed, 0 lived, 1 accepted"

fresh "only a change that lived is accepted"
changes CRASH HANG KILL
: >"$T/accepted.tsv"
accept "$sum" CRASH "never"
accept "$sum" HANG "never"
run 1 "$list" -- --files a/guard.go
logs "1 killed, 0 lived, 0 accepted, 1 timed out, 1 unclear"
logs "; 2 lines matched no change that lived"

fresh "one line accepts one of two changes that look the same"
printf 'package a\n// \303\251\nvar v = SAME // SAME\n' >"$repo/a/guard.go"
commit twice
changes KILL LIVE
jq '.mutants += [.mutants[1] | .mutant.byte_offset = 32]' "$FAKE/mutants.json" >"$T/twice.json"
mv "$T/twice.json" "$FAKE/mutants.json"
twice=$(sum_of "$repo/a/guard.go")
: >"$T/accepted.tsv"
accept "$twice" LIVE "the same value"
run 1 "$list" -- --files a/guard.go
logs "1 killed, 1 lived, 1 accepted"
accept "$twice" LIVE "the same value, the second"
run 0 "$list" -- --files a/guard.go
logs "1 killed, 0 lived, 2 accepted"
printf 'package a\n// \303\251\nvar v = SAME\n' >"$repo/a/guard.go"
commit once

fresh "the counts by kind"
changes KILL:IF HANG:LOS LIVE:IT NOBUILD:IT LIVE2:IF CRASH:NR
: >"$T/accepted.tsv"
accept "$sum" LIVE2 "the same value"
run 1 "$list" -- --files a/guard.go
# row KIND COUNT...: a line of the table
row() { grep -qxE "mutation: $(echo "$*" | sed 's/ / +/g')" "$T/log" || fail "the table lacks: $*"; }
row kind killed lived accepted timed out unclear not viable
row IF 1 0 1 0 0 0
row IT 0 1 0 0 0 1
row LOS 0 0 0 1 0 0
row NR 0 0 0 0 1 0
! grep -q -e LIVE -e SAME "$T/log" || fail "the log names a change"

fresh "results that are not clear"
changes BARE CRASH HANG KILL NOMEMORY NOTOOL
run 1 -- --files a/guard.go
logs "1 killed, 0 lived, 0 accepted, 1 timed out, 4 unclear, 0 not viable"
[ "$(cut -f 4 "$T/out/survivors.tsv" | tr '\n' ' ')" = "unclear unclear timed-out unclear unclear " ] || fail "result file: $(cat "$T/out/survivors.tsv")"
name="results that are not clear are tried again"
run 1 -- --files a/guard.go
tried "BARE BARE CRASH CRASH HANG NOMEMORY NOMEMORY NOTOOL NOTOOL "

fresh "an unclear result that is clear the second time"
changes ONCE
run 0 -- --files a/guard.go
tried "ONCE ONCE "
logs "1 killed, 0 lived, 0 accepted, 0 timed out, 0 unclear, 0 not viable"

fresh "the time limit"
# each change takes 40 s: 27 fit in 18 minutes, and the last ends at the limit
# shellcheck disable=SC2046 # no word has a space
changes $(seq -f 'KILL%02g' 1 30)
run 3 MUTATION_LIMIT=18 -- --files a/guard.go
logs "a/guard.go: 26 of 30 changes: 26 killed"
logs "the last 1 of them are not kept"
row IF 26 0 0 0 0 0
name="a run after the time limit goes on"
run 0 -- --files a/guard.go
tried "KILL26 KILL27 KILL28 KILL29 KILL30 "

fresh "tests that fail without a change after the changes"
changes KILL LIVE
: >"$FAKE/breaks"
run 6 -- --files a/guard.go
[ ! -s "$T/out/survivors.tsv" ] || fail "a result that does not count is in the result file"
name="results that do not count are not kept"
rm "$FAKE/breaks"
run 1 -- --files a/guard.go
tried "KILL LIVE "

fresh "a test log that cannot be kept"
changes HANG
: >"$FAKE/full"
run 4 -- --files a/guard.go
! grep -q timed-out "$T/log" || fail "the log names the result of a change"

fresh "tests that fail without a change"
changes KILL
echo 1 >"$FAKE/baseline-exit"
run 6 -- --files a/guard.go
tried ""
fresh "a pattern that runs no test"
echo 'ok  	example.com/m/a	0.1s [no tests to run]' >"$FAKE/baseline"
run 6 -- --files a/guard.go
tried ""

fresh "a file without changes"
changes
run 7 -- --files a/guard.go
fresh "changes that do not build"
changes NOBUILD
run 7 -- --files a/guard.go
fresh "a list that cannot be read"
echo 'no json' >"$FAKE/mutants.json"
run 4 -- --files a/guard.go
fresh "a change that does not fit the file"
changes KILL
sed 's/"byte_offset": 24/"byte_offset": 23/' "$FAKE/mutants.json" >"$T/moved.json"
mv "$T/moved.json" "$FAKE/mutants.json"
run 4 -- --files a/guard.go
tried ""

fresh "every file of the list"
changes KILL
run 0
tried "KILL "
echo 'a/later.go|a|.' >>"$repo/scripts/mutation-targets.txt"
commit list
name="a listed file that is not in the commit"
run 7
logs "a/later.go: not in this commit"
run 2 -- --files a/later.go

fresh "arguments and settings that are refused"
run 2 -- --files
run 2 -- --files a/guard_test.go
run 2 -- --measure
run 2 MUTATION_LIMIT=0 -- --files a/guard.go
run 2 MUTATION_LIMIT=1.5 -- --files a/guard.go
run 2 MUTATION_TIMEOUT=0 -- --files a/guard.go
run 2 MUTATION_SLUGS=if -- --files a/guard.go

name="the CI of a public repository"
echo '{"repository":{"private":false}}' >"$T/public.json"
echo '{"repository":{"private":true}}' >"$T/private.json"
echo '{}' >"$T/unknown.json"
run 2 GITHUB_ACTIONS=true "GITHUB_EVENT_PATH=$T/public.json" -- --files a/guard.go
run 2 GITHUB_ACTIONS=true "GITHUB_EVENT_PATH=$T/unknown.json" -- --files a/guard.go
run 2 GITHUB_ACTIONS=true GITHUB_EVENT_PATH= -- --files a/guard.go
run 2 CI=true -- --files a/guard.go
tried ""
name="the CI of a private repository"
run 0 CI=true GITHUB_ACTIONS=true "GITHUB_EVENT_PATH=$T/private.json" -- --files a/guard.go

fresh "a download that is not the pinned mewt"
run 4 MUTATION_MEWT= -- --files a/guard.go
logs "refused: mewt-"
tried ""

# The real list: each file is there, and each pattern names a test of its
# package.
name="the list of Cops"
: >"$T/log"
grep -v -e '^#' -e '^$' "$here/mutation-targets.txt" >"$T/targets"
[ -s "$T/targets" ] || fail "it is empty"
while IFS='|' read -r file pkg pattern; do
  case $file in cmd/*.go | internal/*.go) ;; *) fail "$file is not a Go file under cmd/ or internal/" ;; esac
  [ -f "$here/../$file" ] || fail "$file does not exist"
  [ -n "$pattern" ] || fail "$file has no pattern"
  cat "$here/../$pkg"/*_test.go | sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' | grep -qE "$pattern" ||
    fail "$file: no test of $pkg has a name like $pattern"
done <"$T/targets"

echo "mutation_test: ok"

#!/bin/sh
# mutation.sh: changes the guard files of Cops one small step at a time, runs
# the tests of each, and counts the changes that no test noticed.
#
# Usage: sh scripts/mutation.sh [--files] <file.go>...
#        sh scripts/mutation.sh
#   The files are named from the top of the repository and stand in
#   scripts/mutation-targets.txt, with the tests to run for each. Without a
#   file, every file of that list is run.
#
# Where it may run: on a maintainer's machine, or in the CI of a private
# repository. It refuses in the CI of a public one, and in a CI it does not
# know, because the log and the files of a public run are public. In GitHub
# Actions it reads from the event whether the repository is private. A changed
# guard may let a test connect to an address it should refuse, so do not run
# it where that matters.
#
# The log holds counts only, for each file and, at the end, for each kind of
# change. Each change that no test noticed goes to the
# result file, tab separated: file, line, kind of change, result (lived,
# timed-out or unclear), old text, new text. Keep that file private.
#
# Some changes leave the behaviour as it was, so no test can notice them.
# MUTATION_ACCEPTED names a file that lists them, one a line, tab separated:
# sha256 of the changed file, file, line, kind of change, old text, new text,
# reason; the texts are escaped as in the result file. A change that lived and
# is in the list counts as accepted and is not in the result file; one that
# timed out or was unclear is never accepted. One line of the list accepts one
# change. Changes that look the same on one line of the file cannot be told
# apart: they need one line each, with a reason that holds for all of them. A
# line with another sha256 than the file has now is void. The sha256 covers the
# changed file only: a reason that leans on another file must be read again when
# that file changes. The log gives the sha256 of the list and its number of
# lines, to tie a pass to the list that was read. It also says how many lines
# are void, and how many matched no change that lived: both for the files of the
# run only, the second for its kinds of change only and, when the time limit cut
# the run, for the finished files only.
# A line without a reason, or one that cannot be read, stops the run. Keep the
# list private too, and let someone who did not write the reasons read them
# before it is used. It is applied after the kept results, so a new list needs
# no new test run.
#
# It works on a copy of the checked-out commit; a change that is not committed
# is not in it. The changes are made by mewt, a pinned release checked by its
# sha256. The result of each change is kept under a key of the commit, the
# file, Go, mewt and the kinds of change, so a run that was cut goes on from
# there on its own commit only. While a tracked file has a change that is not
# committed, no result is kept or taken from an earlier run. Only killed, lived
# and not-viable (it does not build) are kept; any other result is tried again.
#
# A change is killed when a test failed or the test program panicked. A test
# run that ends in another way (a build that ran out of memory, a program that
# was stopped) is run once more, and is unclear when that says no more.
#
# After every 25 changes, and at the end of a file, the tests run once more
# without a change. Results count and are kept only when they pass then: a full
# disk, for one, would make every change look noticed.
#
# Environment:
#   MUTATION_LIMIT    minutes for the whole run, 1 to 9999 (default 120)
#   MUTATION_TIMEOUT  seconds for one test run of a change, 1 to 9999 (default
#                     300)
#   MUTATION_SLUGS    kinds of change, such as IF,IT,NR (default: all of mewt's);
#                     a pass of some kinds only is no evidence for a release
#   MUTATION_OUT      the result file (default: survivors.tsv in the run folder)
#   MUTATION_DIR      folder in which the run folder is made (default: TMPDIR)
#   MUTATION_KEEP     folder of the kept results (default:
#                     ${XDG_CACHE_HOME:-$HOME/.cache}/cops-mutation)
#   MUTATION_ACCEPTED the list of accepted changes (default: none)
#   MUTATION_MEWT     path of a mewt program that is already checked, to use
#                     instead of the download (the tests)
#
# Needs: go, git, jq, curl, tar with xz, and timeout (gtimeout on macOS).
# Exit codes; with every one but 0 and 8 the log also says NOT A PASS:
#   0    every change is killed, accepted or not viable, and each file has a
#        killed one
#   1    a change lived, timed out or was unclear
#   2    refused: a wrong argument, setting or accepted list, or a CI as above
#   3    the time limit ended the run
#   4    a tool is missing or failed
#   6    tests fail without a change, before or after the changes, or a
#        pattern runs no test
#   7    nothing was tested in a file: it is not in the commit, it has no
#        changes, or none was killed
#   8    as 0, but MUTATION_SLUGS left kinds of change out: no evidence for a
#        release
#   9    the copy of the source was not clean after the changes
#   130  stopped by a signal
set -eu

mewt_version=4.0.0
check_every=25
format=2 # raise it when a result of an older script must not count

REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT=
child=
file=
files_done=0
some_kinds=

say() {
  echo "mutation: $*"
  [ -z "$OUT" ] || echo "$*" >>"$OUT/summary.txt"
}
die() {
  code=$1
  shift
  say "$*"
  exit "$code"
}
finish() {
  rc=$?
  trap - EXIT
  if [ -n "$OUT" ]; then
    git -C "$REPO" worktree remove --force "$OUT/src" >/dev/null 2>&1 || :
    rm -rf "${OUT:?}/src" "${OUT:?}/gocache" "${OUT:?}/home" "${OUT:?}/tool" "${OUT:?}/gen"
  fi
  [ "$rc" -eq 0 ] || [ -n "$some_kinds" ] || echo "mutation: NOT A PASS (exit $rc)"
  exit "$rc"
}
interrupted() {
  if [ -n "$child" ]; then
    kill "$child" 2>/dev/null || :
    wait "$child" || :
  fi
  die 130 "stopped by a signal"
}
trap finish EXIT
trap interrupted INT TERM HUP

command -v jq >/dev/null || die 4 "jq is not installed"
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  private=$(jq -r '.repository.private' "${GITHUB_EVENT_PATH:-/dev/null}" 2>/dev/null) || private=
  [ "$private" = true ] || die 2 "refused: this is not the CI of a private repository"
elif [ -n "${CI:-}" ]; then
  die 2 "refused: CI is set and this is not GitHub Actions, so the log may be public"
fi

if [ "${1:-}" = --files ]; then
  shift
  [ $# -gt 0 ] || die 2 "--files names no file"
fi
for f in "$@"; do
  case $f in
    '' | -* | *[!A-Za-z0-9_./-]*) die 2 "usage: mutation.sh [--files] <file.go>..." ;;
  esac
done
LIMIT=${MUTATION_LIMIT:-120}
TIMEOUT=${MUTATION_TIMEOUT:-300}
SLUGS=${MUTATION_SLUGS:-}
case $LIMIT in 0* | *[!0-9]* | ?????*) die 2 "MUTATION_LIMIT is a whole number of minutes from 1 to 9999" ;; esac
case $TIMEOUT in 0* | *[!0-9]* | ?????*) die 2 "MUTATION_TIMEOUT is a whole number of seconds from 1 to 9999" ;; esac
case $SLUGS in *[!A-Z,]*) die 2 "MUTATION_SLUGS is a list such as IF,IT,NR" ;; esac
deadline=$(($(date +%s) + LIMIT * 60))

for tool in go git; do
  command -v "$tool" >/dev/null || die 4 "$tool is not installed"
done
if command -v timeout >/dev/null; then
  timeout=timeout
elif command -v gtimeout >/dev/null; then
  timeout=gtimeout
else
  die 4 "timeout is not installed"
fi
# sha256: the sum of what it reads
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi | cut -d ' ' -f 1; }

# file_counts: the counts of the file in work, so far
file_counts() {
  tried=$((killed + lived + accepted + timed_out + unclear + not_viable))
  say "$file: $tried of $total changes: $killed killed, $lived lived, $accepted accepted, $timed_out timed out, $unclear unclear, $not_viable not viable; $ran of them run now, in $(($(date +%s) - file_start)) s"
}
# report: the counts of all files by kind of change, and those of the
# accepted list
report() {
  if [ -s "$OUT/tool/by-kind" ]; then
    say "$(printf '%-5s %7s %7s %9s %10s %8s %11s' kind killed lived accepted 'timed out' unclear 'not viable')"
    awk '{ kinds[$1] = 1; n[$1, $2]++ }
      END {
        for (k in kinds)
          printf "%-5s %7d %7d %9d %10d %8d %11d\n", k, n[k, "killed"], n[k, "lived"], n[k, "accepted"],
            n[k, "timed-out"], n[k, "unclear"], n[k, "not-viable"]
      }' "$OUT/tool/by-kind" | sort | while IFS= read -r line; do say "$line"; done
  fi
  [ -z "${MUTATION_ACCEPTED:-}" ] ||
    say "accepted list: $void lines are void, as their sha256 is not that of the file; $unmatched lines matched no change that lived"
}
at_limit() {
  if [ -n "$file" ]; then
    file_counts
    say "$file: the last $unchecked of them are not kept, as the tests did not run again after them"
  fi
  report
  die 3 "the limit of $LIMIT minutes ended the run after $files_done files; start it again to go on"
}
# limited SECONDS LOG COMMAND...: runs a command for at most SECONDS and never
# past the limit of the run. Its output goes to LOG, its exit code to $rc.
limited() {
  max=$1
  log=$2
  shift 2
  left=$((deadline - $(date +%s)))
  [ "$left" -gt 0 ] || at_limit
  [ "$max" -le "$left" ] || max=$left
  # in the background, so that a signal to this script is acted on at once
  "$timeout" -k 30 "$max" "$@" >"$log" 2>&1 &
  child=$!
  rc=0
  wait "$child" || rc=$?
  child=
  # a failure at the limit may come from the limit
  if [ "$rc" -ne 0 ] && [ "$(date +%s)" -ge "$deadline" ]; then at_limit; fi
}

if [ -n "${MUTATION_DIR:-}" ]; then
  mkdir -p "$MUTATION_DIR"
  OUT=$(mktemp -d "$(cd "$MUTATION_DIR" && pwd)/run.XXXXXX")
else
  OUT=$(mktemp -d "${TMPDIR:-/tmp}/cops-mutation.XXXXXX")
fi
KEEP=${MUTATION_KEEP:-${XDG_CACHE_HOME:-$HOME/.cache}/cops-mutation}
SURVIVORS=${MUTATION_OUT:-$OUT/survivors.tsv}
mkdir -p "$KEEP" "$(dirname "$SURVIVORS")" "$OUT/home" "$OUT/tool"
: >"$SURVIVORS"
: >"$OUT/tool/by-kind"
void=0
unmatched=0
accepted_list=$OUT/tool/accepted
: >"$accepted_list"
if [ -n "${MUTATION_ACCEPTED:-}" ]; then
  cat "$MUTATION_ACCEPTED" 2>/dev/null >"$accepted_list" || die 2 "the file of MUTATION_ACCEPTED cannot be read"
  bad=$(awk -F '\t' 'NF != 7 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || $2 == "" || $3 !~ /^[1-9][0-9]*$/ ||
    $4 !~ /^[A-Z]+$/ || $5 == "" || $7 !~ /[^ \r]/ { print NR; exit }' "$accepted_list")
  [ -z "$bad" ] || die 2 "line $bad of the accepted list cannot be read or has no reason"
  say "accepted list: $(awk 'END { print NR }' "$accepted_list") lines, sha256 $(sha256 <"$accepted_list")"
fi
SRC=$OUT/src
git -C "$REPO" worktree add -q --detach "$SRC" HEAD || die 4 "git could not copy the commit"
commit=$(git -C "$SRC" rev-parse HEAD)
say "commit $commit, run folder $OUT"
changed=$(git -C "$REPO" status --porcelain --untracked-files=no) || die 4 "git does not say whether a file has changed"
if [ -n "$changed" ]; then
  say "a tracked file has a change that is not committed: it is not tested, and no result is kept or taken from an earlier run"
  KEEP=$OUT/kept
  mkdir "$KEEP"
fi

LIST=$SRC/scripts/mutation-targets.txt
# tests_of FILE: its lines of the list, as package|pattern
tests_of() { awk -F '|' -v f="$1" '!/^#/ && $1 == f { print substr($0, length($1) + 2) }' "$LIST"; }
if [ $# -gt 0 ]; then
  for f in "$@"; do
    [ -n "$(tests_of "$f")" ] || die 2 "$f is not in scripts/mutation-targets.txt"
    [ -f "$SRC/$f" ] || die 2 "$f is not in this commit"
  done
  printf '%s\n' "$@" | sort -u >"$OUT/files.txt"
else
  awk -F '|' '!/^#/ && NF >= 3 { print $1 }' "$LIST" | sort -u >"$OUT/files.txt"
fi
[ -s "$OUT/files.txt" ] || die 2 "scripts/mutation-targets.txt names no file"

mewt=${MUTATION_MEWT:-}
if [ -z "$mewt" ]; then
  case $(uname -s)/$(uname -m) in
    Linux/x86_64) asset=mewt-x86_64-unknown-linux-gnu want=0e30678a7d090d112b9cf4d2d620053ca9da7c458ed5c2d94010304edded728b ;;
    Darwin/arm64) asset=mewt-aarch64-apple-darwin want=e0ee0fb8eadeade3be22c582e1fcc188865e5a26b7889e1ebd9532099a873f6f ;;
    *) die 4 "no pinned mewt for $(uname -s) $(uname -m)" ;;
  esac
  archive=$OUT/tool/$asset.tar.xz
  limited 300 "$OUT/download.log" curl -q --fail --silent --show-error --location --proto =https --tlsv1.2 \
    -o "$archive" "https://github.com/trailofbits/mewt/releases/download/v$mewt_version/$asset.tar.xz"
  [ "$rc" -eq 0 ] || die 4 "the download of mewt failed; log: $OUT/download.log"
  got=$(sha256 <"$archive")
  [ "$got" = "$want" ] || die 4 "refused: $asset.tar.xz has sha256 $got, the pinned one is $want"
  tar -xJf "$archive" -C "$OUT/tool" --strip-components=1 || die 4 "mewt did not unpack"
  mewt=$OUT/tool/mewt
fi
[ -f "$mewt" ] || die 4 "there is no mewt program"
# mewt_json NAME ARGUMENT...: runs mewt with the configuration in the folder of
# NAME; what it prints goes to NAME.json and its errors to NAME.err, so that
# they do not end up in the JSON. mewt writes its log to the output too: the
# configuration must set the level to error.
mewt_json() {
  name=$1
  shift
  # shellcheck disable=SC2016 # the inner shell expands them
  limited 120 "$name.json" sh -c 'exec "$@" 2>"$0"' "$name.err" "$mewt" --config "$(dirname "$name")/mewt.toml" "$@"
}
if [ -n "$SLUGS" ]; then
  # mewt drops a kind it does not know without a word
  printf "db = 'mewt.sqlite'\n[log]\nlevel = 'error'\n" >"$OUT/tool/mewt.toml"
  mewt_json "$OUT/tool/kinds" print mutations --language go --format json
  # first_line FILE: its first line, as far as it prints
  first_line() { head -n 1 "$1" | LC_ALL=C tr -cd ' -~' | cut -c 1-200; }
  said="its output starts with '$(first_line "$OUT/tool/kinds.json")', its errors with '$(first_line "$OUT/tool/kinds.err")'"
  [ "$rc" -eq 0 ] || die 4 "mewt failed with exit code $rc; $said"
  unknown=$(jq -r --arg kinds "$SLUGS" '($kinds | split(",")) - [.mutations[].slug] | map("\"" + . + "\"") | join(" ")' \
    "$OUT/tool/kinds.json" 2>/dev/null) || die 4 "mewt gave no list of kinds that can be read; $said"
  [ -z "$unknown" ] || die 2 "MUTATION_SLUGS has a kind that mewt does not know: $unknown"
fi

# The tests get an empty home folder: a changed guard must not write to the
# one of the person who runs this. The module cache stays the real one.
GOMODCACHE=$(go env GOMODCACHE)
GOCACHE=$OUT/gocache
export GOMODCACHE GOCACHE
{
  echo "commit $commit, format $format, mewt $(sha256 <"$mewt"), kinds ${SLUGS:-all}"
  go -C "$SRC" env GOVERSION GOOS GOARCH GOFLAGS CGO_ENABLED
} >"$OUT/setup.txt" || die 4 "go does not run"
# run_tests SECONDS LOG PACKAGE PATTERN [-v]
run_tests() {
  limited "$1" "$2" env "HOME=$OUT/home" go -C "$SRC" test -vet=off -count=1 -timeout 0 ${5:+"$5"} -run "$4" "./$3"
}

# unchanged_tests LOG PACKAGE PATTERN: runs tests without a change and sets
# $passed, how many passed. Tests that fail without a change would make every
# change look noticed.
unchanged_tests() {
  run_tests 900 "$1" "$2" "$3" -v
  [ "$rc" -eq 0 ] || die 6 "$2: its tests fail without a change, so results since they last passed do not count; log: $1"
  passed=$(grep -c '^--- PASS' "$1" || :)
  [ "$passed" -gt 0 ] || die 6 "$2: the pattern runs no test"
}

while read -r f; do
  [ ! -f "$SRC/$f" ] || tests_of "$f"
done <"$OUT/files.txt" | sort -u >"$OUT/tests.txt"
n=0
while IFS='|' read -r pkg pattern; do
  n=$((n + 1))
  unchanged_tests "$OUT/baseline-$n.log" "$pkg" "$pattern"
  say "$pkg: $passed tests pass without a change"
done <"$OUT/tests.txt"

gen=$OUT/gen
# make_changes: lists the changes of $file in gen/changes, one JSON object a
# line, in an order that is the same on every run
make_changes() {
  rm -rf "${gen:?}"
  mkdir "$gen"
  {
    echo "db = 'mewt.sqlite'"
    echo '[log]'
    echo "level = 'error'"
    echo '[targets]'
    echo "include = ['$SRC/$file']"
    if [ -n "$SLUGS" ]; then
      echo '[run]'
      echo "mutations = ['$(echo "$SLUGS" | sed "s/,/', '/g")']"
    fi
  } >"$gen/mewt.toml"
  limited 120 "$gen/mutate.log" "$mewt" --config "$gen/mewt.toml" mutate
  [ "$rc" -eq 0 ] || die 4 "$file: mewt failed with exit code $rc"
  mewt_json "$gen/mewt" print mutants --format json
  [ "$rc" -eq 0 ] || die 4 "$file: mewt failed with exit code $rc"
  jq -c '[.mutants[].mutant | select(.old_text != .new_text)]
    | unique_by([.byte_offset, .old_text, .new_text])[]' "$gen/mewt.json" >"$gen/changes" 2>/dev/null ||
    die 4 "$file: mewt gave no list that can be read"
  # the same changes as line, kind, old text and new text, as in the result file
  jq -r '[.line_offset + 1, .mutation_slug, .old_text, .new_text] | @tsv' "$gen/changes" >"$gen/rows"
}

# find_accepted: writes the accepted changes of $file to gen/accepted, in the
# form of gen/rows, and counts the void lines
find_accepted() {
  sum=$(sha256 <"$SRC/$file")
  void=$((void + $(awk -F '\t' -v f="$file" -v sum="$sum" '$2 == f && $1 != sum { n++ } END { print n + 0 }' "$accepted_list")))
  awk -F '\t' -v f="$file" -v sum="$sum" -v kinds="$SLUGS" \
    '$2 == f && $1 == sum && (kinds == "" || index("," kinds ",", "," $4 ","))' "$accepted_list" |
    cut -f 3-6 >"$gen/accepted"
  : >"$gen/used"
}

# is_accepted: whether the change in gen/row is in the list, in more lines than
# changes that look the same have used
is_accepted() {
  lines=$(LC_ALL=C grep -cxF -f "$gen/row" "$gen/accepted" || :)
  used=$(LC_ALL=C grep -cxF -f "$gen/row" "$gen/used" || :)
  [ "$used" -lt "$lines" ] || return 1
  cat "$gen/row" >>"$gen/used"
}

# find_kept: sets $kept, the file of the kept results of $file, named by the
# key; a line is the number of a change and its result
find_kept() {
  cat "$OUT/setup.txt" "$gen/changes" >"$gen/key"
  kept=$KEEP/$(echo "$file" | tr / -)-$(sha256 <"$gen/key" | cut -c 1-32).txt
  [ -f "$kept" ] || : >"$kept"
}

# check_and_keep: runs the tests of $file without a change; when they pass, the
# results since the last time are kept and go to the result file
check_and_keep() {
  git -C "$SRC" diff --quiet || die 9 "$file: the copy of the source is not clean after the changes"
  while IFS='|' read -r pkg pattern; do
    unchanged_tests "$OUT/after.log" "$pkg" "$pattern"
  done <"$gen/tests"
  # the empty line ends a line that an earlier run could not finish
  { echo && cat "$gen/unchecked"; } >>"$kept"
  cat "$gen/unchecked-rows" >>"$SURVIVORS"
  : >"$gen/unchecked"
  : >"$gen/unchecked-rows"
  unchecked=0
}

# apply_change: writes $file with the change in gen/one; offsets are in bytes
apply_change() {
  at=$(jq .byte_offset "$gen/one")
  len=$(jq '.old_text | utf8bytelength' "$gen/one")
  jq -j .old_text "$gen/one" >"$gen/old"
  jq -j .new_text "$gen/one" >"$gen/new"
  tail -c "+$((at + 1))" "$gen/orig" | head -c "$len" | cmp -s - "$gen/old" ||
    die 4 "$file: a change does not fit the file"
  {
    head -c "$at" "$gen/orig"
    cat "$gen/new"
    tail -c "+$((at + len + 1))" "$gen/orig"
  } >"$SRC/$file"
}

# read_result: sets $result from the exit code $rc and the log of a test run
tab=$(printf '\t')
read_result() {
  result=unclear
  case $rc in
    0) result=lived ;;
    124 | 137) result=timed-out ;;
    1)
      if grep -q -e '^signal: ' -e 'signal: killed' -e 'signal: terminated' -e 'out of memory' \
        -e 'cannot allocate memory' -e 'no space left' -e 'internal compiler error' "$gen/log"; then
        :
      elif grep -q -e '\[build failed\]' -e '\[setup failed\]' "$gen/log"; then
        # only an error at a place in a file comes from the change
        if grep -q '^[^ :]*\.go:[0-9][0-9]*:[0-9][0-9]*: ' "$gen/log"; then result=not-viable; fi
      elif grep -q "^FAIL$tab" "$gen/log" && grep -q -e '^--- FAIL: ' -e '^panic: ' "$gen/log"; then
        result=killed
      fi
      ;;
  esac
}

# try_change: runs the tests of $file on the change in gen/one; sets $verdict
try_change() {
  apply_change
  verdict=lived
  while IFS='|' read -r pkg pattern; do
    run_tests "$TIMEOUT" "$gen/log" "$pkg" "$pattern"
    read_result
    if [ "$result" = unclear ]; then
      run_tests "$TIMEOUT" "$gen/log" "$pkg" "$pattern"
      read_result
    fi
    case $result in
      lived) ;;
      killed | not-viable)
        verdict=$result
        break
        ;;
      *)
        verdict=$result
        # the message of cp would hold the number and the result
        cp "$gen/log" "$OUT/$verdict-$(echo "$file" | tr / -)-$i.log" 2>/dev/null || die 4 "$file: a test log could not be kept"
        ;;
    esac
  done <"$gen/tests"
  cp "$gen/orig" "$SRC/$file"
}

not_noticed=0
untested=0
while read -r f; do
  if [ ! -f "$SRC/$f" ]; then
    say "$f: not in this commit, so nothing was tested"
    untested=1
    continue
  fi
  file=$f total=0 killed=0 lived=0 accepted=0 timed_out=0 unclear=0 not_viable=0 ran=0 unchecked=0
  file_start=$(date +%s)
  make_changes
  find_kept
  find_accepted
  cp "$SRC/$file" "$gen/orig"
  tests_of "$file" >"$gen/tests"
  : >"$gen/unchecked"
  : >"$gen/unchecked-rows"
  total=$(wc -l <"$gen/changes" | tr -d ' ')
  i=0
  while [ "$i" -lt "$total" ]; do
    i=$((i + 1))
    sed -n "${i}p" "$gen/changes" >"$gen/one"
    sed -n "${i}p" "$gen/rows" >"$gen/row"
    verdict=$(awk -v i="$i" 'NF == 2 && $1 == i { v = $2 } END { print v }' "$kept")
    rows=$SURVIVORS
    case $verdict in
      killed | lived | not-viable) ;;
      *)
        try_change
        ran=$((ran + 1))
        unchecked=$((unchecked + 1))
        rows=$gen/unchecked-rows
        case $verdict in killed | lived | not-viable) echo "$i $verdict" >>"$gen/unchecked" ;; esac
        ;;
    esac
    # after the result is noted to be kept, so the list changes no kept result
    if [ "$verdict" = lived ] && is_accepted; then verdict=accepted; fi
    echo "$(cut -f 2 "$gen/row") $verdict" >>"$OUT/tool/by-kind"
    case $verdict in
      killed) killed=$((killed + 1)) ;;
      lived) lived=$((lived + 1)) ;;
      accepted) accepted=$((accepted + 1)) ;;
      not-viable) not_viable=$((not_viable + 1)) ;;
      timed-out) timed_out=$((timed_out + 1)) ;;
      *) unclear=$((unclear + 1)) ;;
    esac
    case $verdict in
      killed | accepted | not-viable) ;;
      *)
        jq -r --arg file "$file" --arg verdict "$verdict" \
          '[$file, .line_offset + 1, .mutation_slug, $verdict, .old_text, .new_text] | @tsv' "$gen/one" >>"$rows"
        ;;
    esac
    [ "$unchecked" -lt "$check_every" ] || check_and_keep
  done
  [ "$unchecked" -eq 0 ] || check_and_keep
  file_counts
  unmatched=$((unmatched + $(wc -l <"$gen/accepted") - accepted))
  [ "$((lived + timed_out + unclear))" -eq 0 ] || not_noticed=1
  if [ "$killed" -eq 0 ]; then
    say "$file: no change was killed, so nothing was tested"
    untested=1
  fi
  file=
  files_done=$((files_done + 1))
done <"$OUT/files.txt"

report
[ "$not_noticed" -eq 0 ] || die 1 "not every change was noticed; the result file is $SURVIVORS"
[ "$untested" -eq 0 ] || die 7 "not every file was tested"
if [ -n "$SLUGS" ]; then
  say "PASS of the kinds $SLUGS only: $files_done files; the other kinds of change were not tried, so this is no evidence for a release"
  some_kinds=1
  exit 8
else
  say "PASS: $files_done files, every change was noticed, is accepted or does not build"
fi

#!/bin/sh
# macos-ci-passed.sh SHA
#
# Passes only when the job "test (macos-15-intel)" of the ci.yml run on main
# for exactly the commit SHA passed. release.yml runs it instead of a macOS
# test job of its own: macOS runners are scarce, and a job that waits for
# one was cancelled half way through a release. The macOS tests of a commit
# run when it lands on main; the release reads their result.
#
# Needs gh and jq, GH_REPO (owner/name) and GH_TOKEN with actions: read.
# Exit 0: passed. Exit 1: not passed, or the API could not be read; one
# line on stderr says which and what to do. Exit 2: wrong use.
set -eu

job='test (macos-15-intel)'

usage() {
	echo "usage: macos-ci-passed.sh SHA (a full commit hash, 40 lower-case hex digits)" >&2
	exit 2
}

[ $# -eq 1 ] || usage
sha=$1
# only a full hash goes into the API address below
case $sha in '' | *[!0-9a-f]*) usage ;; esac
[ ${#sha} -eq 40 ] || usage
: "${GH_REPO:?set GH_REPO to owner/name}"

stop() {
	echo "::error::$1" >&2
	exit 1
}
rerun="Rerun CI on main for $sha, then rerun this job."

runs=$(gh api "repos/$GH_REPO/actions/workflows/ci.yml/runs?head_sha=$sha&event=push&branch=main&per_page=100") ||
	stop "could not read the runs of ci.yml for $sha from the GitHub API. Rerun this job."

# The query asks for these runs only; the filter holds whatever the API
# returns. Only a push to main of this repository counts: a pull request
# from a fork may name its branch main.
run=$(printf '%s\n' "$runs" | jq -c --arg sha "$sha" --arg repo "$GH_REPO" '
	[.workflow_runs[]
	 | select(.head_sha == $sha and .head_branch == "main" and .event == "push"
	          and .path == ".github/workflows/ci.yml" and .head_repository.full_name == $repo)]
	| sort_by(.created_at) | last // empty | {id, html_url}') ||
	stop "could not read the runs of ci.yml for $sha from the GitHub API. Rerun this job."
[ -n "$run" ] || stop "no run of ci.yml on main for $sha. $rerun"
id=$(printf '%s\n' "$run" | jq -r .id)
url=$(printf '%s\n' "$run" | jq -r .html_url)

# filter=latest: the jobs of the newest attempt, so a rerun counts
jobs=$(gh api "repos/$GH_REPO/actions/runs/$id/jobs?filter=latest&per_page=100") ||
	stop "could not read the jobs of $url from the GitHub API. Rerun this job."
state=$(printf '%s\n' "$jobs" | jq -r --arg job "$job" '
	[.jobs[] | select(.name == $job)] | first // empty
	| "\(.status) \(.conclusion // "")"') ||
	stop "could not read the jobs of $url from the GitHub API. Rerun this job."

case $state in
'') stop "the run of ci.yml on main for $sha ($url) has no job $job. $rerun" ;;
'completed success') echo "$job passed for $sha in $url" ;;
completed*) stop "$job of ci.yml on main for $sha ended ${state#completed } ($url). $rerun" ;;
*) stop "$job of ci.yml on main for $sha is still ${state% } ($url). Wait for it to finish, then rerun this job." ;;
esac

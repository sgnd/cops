package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The tests below run .github/scripts/macos-ci-passed.sh, the check the
// release workflow makes instead of waiting for a macOS runner, with sh. A
// fake gh first in PATH answers the two GitHub API calls from files and logs
// each call. Nothing goes to the network.

const sha = "e691adbbf3c06b4932cefc8930d17bd32d67a75b"

// fakeGh answers gh api PATH: the runs of ci.yml from $FAKE_RUNS, the jobs
// of a run from $FAKE_JOBS. FAKE_FAIL makes every call fail as gh does when
// the API cannot be reached.
const fakeGh = `#!/bin/sh
echo "$*" >>"$FAKE_LOG"
[ -z "$FAKE_FAIL" ] || { echo "gh: HTTP 502" >&2; exit 1; }
case "$2" in
  */actions/workflows/ci.yml/runs\?*) cat "$FAKE_RUNS" ;;
  */actions/runs/*/jobs\?*) cat "$FAKE_JOBS" ;;
  *) echo "fake gh: unexpected call $*" >&2; exit 9 ;;
esac
`

// run is a ci.yml run as the API lists it, with the fields the script reads.
func ciRun(id, headSHA, branch, event, repo, created string) string {
	return `{"id":` + id + `,"head_sha":"` + headSHA + `","head_branch":"` + branch +
		`","event":"` + event + `","path":".github/workflows/ci.yml","created_at":"` + created +
		`","html_url":"https://github.com/sgnd/cops/actions/runs/` + id +
		`","head_repository":{"full_name":"` + repo + `"}}`
}

func ciRuns(rs ...string) string {
	return `{"total_count":` + strconv.Itoa(len(rs)) + `,"workflow_runs":[` + strings.Join(rs, ",") + `]}`
}

// job is a job of a run as the API lists it.
func ciJob(name, status, conclusion string) string {
	c := "null"
	if conclusion != "" {
		c = `"` + conclusion + `"`
	}
	return `{"name":"` + name + `","status":"` + status + `","conclusion":` + c +
		`,"html_url":"https://github.com/sgnd/cops/actions/runs/1/job/2"}`
}

func ciJobs(js ...string) string {
	return `{"total_count":` + strconv.Itoa(len(js)) + `,"jobs":[` + strings.Join(js, ",") + `]}`
}

var green = ciRun("51138350399", sha, "main", "push", "sgnd/cops", "2026-12-22T18:37:53Z")

type check struct {
	code           int
	stdout, stderr string
	calls          []string
}

func runCheck(t *testing.T, runsJSON, jobsJSON string, env []string, args ...string) check {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the check runs on a Linux runner")
	}
	script, err := filepath.Abs("../../.github/scripts/macos-ci-passed.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "fakebin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(bin, "gh"), []byte(fakeGh), 0o755)
	write(t, filepath.Join(tmp, "runs.json"), []byte(runsJSON), 0o644)
	write(t, filepath.Join(tmp, "jobs.json"), []byte(jobsJSON), 0o644)
	log := filepath.Join(tmp, "calls")
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Env = append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + tmp, "GH_REPO=sgnd/cops",
		"FAKE_RUNS=" + filepath.Join(tmp, "runs.json"), "FAKE_JOBS=" + filepath.Join(tmp, "jobs.json"), "FAKE_LOG=" + log,
	}, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("sh macos-ci-passed.sh: %v", err)
		}
		code = ee.ExitCode()
	}
	var calls []string
	if b, err := os.ReadFile(log); err == nil {
		calls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return check{code, stdout.String(), stderr.String(), calls}
}

const rerun = "Rerun CI on main for " + sha + ", then rerun this job."

// A passed macOS job in the main run of exactly this commit lets the
// release go on, and the script asks the API for that commit's push runs
// on main only.
func TestMacOSCheckPassesOnAGreenMainRun(t *testing.T) {
	r := runCheck(t, ciRuns(green), ciJobs(ciJob("gate", "completed", "success"), ciJob("test (macos-15-intel)", "completed", "success")), nil, sha)
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "test (macos-15-intel) passed for "+sha) {
		t.Errorf("stdout %q does not say the macOS job passed", r.stdout)
	}
	want := []string{
		"api repos/sgnd/cops/actions/workflows/ci.yml/runs?head_sha=" + sha + "&event=push&branch=main&per_page=100",
		"api repos/sgnd/cops/actions/runs/51138350399/jobs?filter=latest&per_page=100",
	}
	if strings.Join(r.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("gh calls\n%s\nwant\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
	}
}

// Every state of the macOS job but a pass stops the release with one line
// that names the state, the run and what to do.
func TestMacOSCheckStopsUnlessTheJobPassed(t *testing.T) {
	for _, c := range []struct{ status, conclusion, want, todo string }{
		{"completed", "cancelled", "ended cancelled", rerun},
		{"completed", "failure", "ended failure", rerun},
		{"completed", "skipped", "ended skipped", rerun},
		{"completed", "timed_out", "ended timed_out", rerun},
		{"in_progress", "", "is still in_progress", "Wait for it to finish, then rerun this job."},
		{"queued", "", "is still queued", "Wait for it to finish, then rerun this job."},
	} {
		r := runCheck(t, ciRuns(green), ciJobs(ciJob("test (macos-15-intel)", c.status, c.conclusion)), nil, sha)
		if r.code != 1 {
			t.Errorf("%s/%s: exit %d, want 1", c.status, c.conclusion, r.code)
		}
		want := "::error::test (macos-15-intel) of ci.yml on main for " + sha + " " + c.want +
			" (https://github.com/sgnd/cops/actions/runs/51138350399). " + c.todo + "\n"
		if r.stderr != want {
			t.Errorf("%s/%s: stderr\n%q\nwant\n%q", c.status, c.conclusion, r.stderr, want)
		}
		if r.stdout != "" {
			t.Errorf("%s/%s: stdout %q, want nothing", c.status, c.conclusion, r.stdout)
		}
	}
}

// No run of ci.yml on main for the commit stops the release. Runs of the
// same commit that are not a push to main of this repository do not count:
// a pull request (from a fork, or from a branch of this repository) whose
// branch is named main, a push run of another branch, a run in another
// repository, a run of another workflow.
func TestMacOSCheckStopsWithoutAMainPushRun(t *testing.T) {
	passed := ciJobs(ciJob("test (macos-15-intel)", "completed", "success"))
	for name, rs := range map[string]string{
		"no run":           ciRuns(),
		"pull request":     ciRuns(ciRun("7", sha, "main", "pull_request", "someone/cops", "2026-12-22T18:37:53Z")),
		"own pull request": ciRuns(ciRun("11", sha, "main", "pull_request", "sgnd/cops", "2026-12-22T18:37:53Z")),
		"other branch":     ciRuns(ciRun("8", sha, "fix/x", "push", "sgnd/cops", "2026-12-22T18:37:53Z")),
		"other repository": ciRuns(ciRun("9", sha, "main", "push", "someone/cops", "2026-12-22T18:37:53Z")),
		"other commit":     ciRuns(ciRun("10", strings.Repeat("a", 40), "main", "push", "sgnd/cops", "2026-12-22T18:37:53Z")),
		"other workflow":   ciRuns(strings.Replace(green, ".github/workflows/ci.yml", ".github/workflows/release.yml", 1)),
	} {
		r := runCheck(t, rs, passed, nil, sha)
		if r.code != 1 {
			t.Errorf("%s: exit %d, want 1", name, r.code)
		}
		want := "::error::no run of ci.yml on main for " + sha + ". " + rerun + "\n"
		if r.stderr != want {
			t.Errorf("%s: stderr\n%q\nwant\n%q", name, r.stderr, want)
		}
		if len(r.calls) != 1 {
			t.Errorf("%s: %d gh calls, want only the list of runs", name, len(r.calls))
		}
	}
}

// When the commit has two runs on main, the newest decides.
func TestMacOSCheckReadsTheNewestRun(t *testing.T) {
	older := ciRun("100", sha, "main", "push", "sgnd/cops", "2026-12-22T10:00:00Z")
	newer := ciRun("200", sha, "main", "push", "sgnd/cops", "2026-12-22T11:00:00Z")
	r := runCheck(t, ciRuns(newer, older), ciJobs(ciJob("test (macos-15-intel)", "completed", "success")), nil, sha)
	if r.code != 0 || len(r.calls) != 2 || !strings.Contains(r.calls[1], "/actions/runs/200/jobs") {
		t.Errorf("exit %d, calls %q: want the jobs of run 200", r.code, r.calls)
	}
}

// A run without the required macOS job stops the release rather than
// passing it: the job was renamed, the matrix lost it, or only the arm64
// job (not required) is there.
func TestMacOSCheckStopsWhenTheJobIsMissing(t *testing.T) {
	r := runCheck(t, ciRuns(green), ciJobs(ciJob("gate", "completed", "success"), ciJob("test (macos-latest)", "completed", "success")), nil, sha)
	want := "::error::the run of ci.yml on main for " + sha +
		" (https://github.com/sgnd/cops/actions/runs/51138350399) has no job test (macos-15-intel). " + rerun + "\n"
	if r.code != 1 || r.stderr != want {
		t.Errorf("exit %d, stderr\n%q\nwant 1 and\n%q", r.code, r.stderr, want)
	}
}

// A failed API call stops the release; it never counts as a pass.
func TestMacOSCheckStopsWhenTheAPIFails(t *testing.T) {
	r := runCheck(t, ciRuns(green), ciJobs(ciJob("test (macos-15-intel)", "completed", "success")), []string{"FAKE_FAIL=1"}, sha)
	want := "::error::could not read the runs of ci.yml for " + sha + " from the GitHub API. Rerun this job.\n"
	if r.code != 1 || !strings.HasSuffix(r.stderr, want) || r.stdout != "" {
		t.Errorf("exit %d, stdout %q, stderr %q: want 1 and a line ending %q", r.code, r.stdout, r.stderr, want)
	}
}

// Only a full commit hash goes into the API address; anything else stops
// before a call is made.
func TestMacOSCheckRefusesAnythingButAFullCommitHash(t *testing.T) {
	passed := ciJobs(ciJob("test (macos-15-intel)", "completed", "success"))
	for _, args := range [][]string{
		{},
		{""},
		{"e691adb"},
		{strings.ToUpper(sha)},
		{sha + "0"},
		{sha[:39] + "&"},
		{sha, sha},
	} {
		r := runCheck(t, ciRuns(green), passed, nil, args...)
		if r.code != 2 || len(r.calls) != 0 {
			t.Errorf("args %q: exit %d after %d gh calls, want 2 and none", args, r.code, len(r.calls))
		}
		if !strings.Contains(r.stderr, "usage: macos-ci-passed.sh SHA") {
			t.Errorf("args %q: stderr %q, want the usage line", args, r.stderr)
		}
	}
}

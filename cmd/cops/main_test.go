package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// The release version reaches the output; a buffer is a program, so it is
// the envelope.
func TestRunVersionGivesTheVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"--version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	var e struct {
		OK   bool `json:"ok"`
		Data struct{ Version string }
	}
	if err := json.Unmarshal(out.Bytes(), &e); err != nil || !e.OK || e.Data.Version != "dev" {
		t.Fatalf("stdout = %q (%v), want an envelope with version dev", out.String(), err)
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", errOut.String())
	}
}

// A buffer is not a terminal, so the caller is a program: it gets the envelope.
func TestRunUnknownCommandFailsWithEnvelope(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"nope"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	var e struct {
		OK    bool `json:"ok"`
		Error struct{ Code string }
	}
	if err := json.Unmarshal(out.Bytes(), &e); err != nil {
		t.Fatalf("stdout is not an envelope: %v: %q", err, out.String())
	}
	if e.OK || e.Error.Code != "USAGE" {
		t.Fatalf("envelope = %+v, want USAGE error", e)
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", errOut.String())
	}
}

func TestRunRoutesThroughTheTable(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"blue", "project", "git", "check"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (COMING_SOON)", code)
	}
}

// The release build stamps main.version and main.commit with -ldflags -X,
// as the release workflow does. A rename of either variable would leave a
// release that calls itself a development build, so this builds cops the
// same way and asks it. stdout is a pipe, so the answer is the envelope.
func TestStampedBuildNamesItsVersionAndCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cops")
	}
	const sha = "0123456789abcdef0123456789abcdef01234567"
	bin := buildCops(t, "-X main.version=v9.8.7 -X main.commit="+sha)
	got, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("cops version: %v", err)
	}
	var e struct {
		Data struct{ Version, Commit string }
	}
	if err := json.Unmarshal(got, &e); err != nil || e.Data.Version != "v9.8.7" || e.Data.Commit != sha {
		t.Fatalf("cops version = %q, want version v9.8.7 and commit %s", got, sha)
	}
}

// buildCops builds cops into a temporary folder with the given -ldflags, as
// the release workflow builds it, and returns the path of the binary.
func buildCops(t *testing.T, ldflags string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cops")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, ".")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return bin
}

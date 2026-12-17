package main

import (
	"bytes"
	"encoding/json"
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
		t.Fatalf("exit code = %d, want 1 (NOT_BUILT)", code)
	}
}

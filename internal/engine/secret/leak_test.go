package secret

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// checkNoLeak fails when any 6-byte window of a fake body is in out. The
// failure names the output and the rule, never the window.
func checkNoLeak(t *testing.T, name, out string) {
	t.Helper()
	for _, f := range fakes() {
		if i := leakAt(f.body, out); i >= 0 {
			t.Errorf("%s holds part of the fake %s value (from byte %d)", name, f.rule, i)
		}
	}
}

// A found value never reaches the report: the whole report, written every
// way, holds no 6-byte window of any value the scan found. The key is fixed: the
// ID of a finding is 64 hex digits, and under a random key one of them holds six
// digits of a fake value of hex digits now and then.
func TestReportNeverHoldsTheValue(t *testing.T) {
	files := map[string]string{}
	for i, f := range fakes() {
		files[fmt.Sprintf("dir%d/file.txt", i)] = "line one\n" + fakeLine(f) + "\n"
	}
	root := writeTree(t, files)
	r, err := engine.New(1, New(Config{Key: testKey}))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindSecret}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed() || len(rep.Findings) != len(fakes()) {
		t.Fatalf("failed = %v, findings = %d, want a clean run with %d", rep.Failed(), len(rep.Findings), len(fakes()))
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	checkNoLeak(t, "the report JSON", string(b))
	checkNoLeak(t, "the report %v", fmt.Sprintf("%v", rep))
	checkNoLeak(t, "the report %+v", fmt.Sprintf("%+v", rep))
	checkNoLeak(t, "the report %#v", fmt.Sprintf("%#v", rep))
	// Without a key the engine makes one. The summary holds numbers only.
	_, sum, err := New(Config{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	checkNoLeak(t, "the summary", fmt.Sprintf("%#v", sum))
}

// No error holds a value: not a load error over a rule file that holds
// one, and not a scan error over a file that holds one.
func TestErrorsNeverHoldTheValue(t *testing.T) {
	var outs []string
	for _, f := range fakes() {
		v := strings.ReplaceAll(f.body, "\n", "")
		for _, src := range []string{
			"[[rules]\nid = \"" + v + "\"",                                  // not TOML, on the line of the value
			"[[rules]]\nid = " + v,                                          // a bare word where a value must be
			"[[rules]]\nid = \"" + v + "\"\nregex = 'a'",                    // the value as the id
			"[[rules]]\nid = \"a\"\nregex = '(" + v + "'",                   // in a regex that does not compile
			"[[rules]]\nid = \"a\"\nregex = 'a'\nsecretGroup = '" + v + "'", // a key of the wrong type
			"[allowlist]\nregexes = ['(" + v + "']\n[[rules]]\nid = \"a\"\nregex = 'a'",
		} {
			_, err := Load([]byte(src))
			if err == nil {
				t.Fatalf("a broken rule file for %s loaded", f.rule)
			}
			outs = append(outs, err.Error())
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		files := map[string]string{}
		for i, f := range fakes() {
			files[fmt.Sprintf("f%d.txt", i)] = fakeLine(f)
		}
		root := writeTree(t, files)
		if err := os.Chmod(filepath.Join(root, "f3.txt"), 0o000); err != nil {
			t.Fatal(err)
		}
		_, _, err := New(Config{Key: testKey}).Scan(context.Background(), root)
		if err == nil {
			t.Fatal("a scan over an unreadable file did not fail")
		}
		outs = append(outs, err.Error())
		// Through the runner the engine is failed, with a fixed reason.
		r, nerr := engine.New(1, New(Config{Key: testKey}))
		if nerr != nil {
			t.Fatal(nerr)
		}
		rep, rerr := r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindSecret}})
		if rerr != nil || !rep.Failed() {
			t.Fatalf("run error = %v, failed = %v, want a failed report", rerr, rep.Failed())
		}
		b, _ := json.Marshal(rep)
		outs = append(outs, string(b))
	}
	for i, out := range outs {
		checkNoLeak(t, fmt.Sprintf("error %d", i), out)
	}
}

// A rule file that does not load fails the engine through the runner;
// the run is never clean.
func TestFailedLoadIsAFailedEngine(t *testing.T) {
	r, err := engine.New(1, New(Config{Rules: []byte("[[rules]]\nid = \"a\"\nregex = '('")}))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: t.TempDir(), Only: []finding.Kind{finding.KindSecret}})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Failed() || rep.Kinds[0].Status != engine.StatusFailed || rep.Kinds[0].Reason != engine.ReasonError {
		t.Errorf("secret = %s %q, want failed with an error", rep.Kinds[0].Status, rep.Kinds[0].Reason)
	}
}

// What the scan skipped and dropped reaches the run report.
func TestRunReportsTheCounts(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.txt":           tok("0001") + "\n" + tok("0002") + "\n",
		"bin.png":         "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
		"big.txt":         strings.Repeat("a", 300),
		"bad.js":          "x = 1;\x00 y = 2;\n",
		".gitleaksignore": "a.txt:test-token:2\nzz:a.txt:test-token:1\n",
	})
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	r, err := engine.New(1, New(Config{Rules: []byte(testRules + "colour = 'x'\n"), MaxFileSize: 100, UseIgnoreFile: true}))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(context.Background(), engine.Options{Root: root, Only: []finding.Kind{finding.KindSecret}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[engine.Count]int{
		engine.CountFiles: 2, engine.CountBinary: 1, engine.CountTooLarge: 1,
		engine.CountIgnored: 1, engine.CountIgnoreOther: 1, engine.CountUnknownKeys: 1,
		engine.CountUnreadable: 1, engine.CountOutOfRoot: 1,
	}
	if got := rep.Kinds[0].Counts; !maps.Equal(got, want) {
		t.Errorf("counts = %v, want %v", got, want)
	}
}

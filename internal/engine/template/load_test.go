package template

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// LoadDir reads the .yaml and .yml files under a folder and its subfolders,
// keeps the ones that parse and are safe to run, counts the ones the parser
// refused, and ignores files that are not templates.
func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("http.yaml", httpTmpl)
	write("nested/dns.yml", "id: dns-answer\ninfo:\n  name: DNS\n  severity: info\ndns:\n  - name:\n      - \"a.test\"\n    matchers:\n      - type: word\n        words:\n          - \"x\"\n")
	write("code.yaml", "id: bad\ninfo:\n  name: bad\ncode: []\n") // refused: a code template
	write("notes.txt", "not a template")                          // ignored: not yaml
	write("README.md", "# templates")                             // ignored: not yaml

	tmpls, loaded, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if loaded.Files != 3 || loaded.Refused != 1 {
		t.Errorf("loaded = %+v, want 3 files, 1 refused", loaded)
	}
	if !slices.Equal(loaded.RefusedFiles, []Refusal{{"code.yaml", "a code template runs code on this machine and is refused"}}) {
		t.Errorf("refused files = %q, want code.yaml and why", loaded.RefusedFiles)
	}
	for i := range MaxRefused + 2 {
		write(fmt.Sprintf("sub/bad%d.yaml", i), "code: []\n")
	}
	if _, loaded, err = LoadDir(dir); err != nil || loaded.Refused != MaxRefused+3 || len(loaded.RefusedFiles) != MaxRefused || loaded.RefusedFiles[1].Name != "sub/bad0.yaml" {
		t.Errorf("many refused: %+v, %v; want %d counted and %d named", loaded, err, MaxRefused+3, MaxRefused)
	}
	ids := map[string]bool{}
	for _, tmpl := range tmpls {
		ids[tmpl.ID] = true
	}
	if len(tmpls) != 2 || !ids["missing-admin-page"] || !ids["dns-answer"] {
		t.Errorf("loaded templates = %v, want the http and dns ones", ids)
	}
}

// A folder that does not exist is the one error LoadDir returns.
func TestLoadDirMissingFolder(t *testing.T) {
	if _, _, err := LoadDir(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("LoadDir of a missing folder returned no error")
	}
}

// End to end through the loader: a template file read from a folder runs
// against a loopback fixture and produces one finding.
func TestLoadDirRunsAgainstFixture(t *testing.T) {
	port, accepted := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("welcome to the admin panel v1.4"))
			return
		}
		w.WriteHeader(404)
	}))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "admin.yaml"), []byte(httpTmpl), 0o644); err != nil {
		t.Fatal(err)
	}
	tmpls, loaded, err := LoadDir(dir)
	if err != nil || loaded.Files != 1 || len(tmpls) != 1 {
		t.Fatalf("LoadDir = %+v, %+v, %v", tmpls, loaded, err)
	}
	e := New(Config{OnlyLoopback: true, Templates: tmpls})
	res := runOn(t, e, port, "127.0.0.1")
	if accepted.Load() == 0 {
		t.Fatal("the fixture was never reached")
	}
	f := hasRule(res, "missing-admin-page")
	if f == nil {
		t.Fatalf("the loaded template gave no finding: %+v", res.Findings)
	}
	if f.Kind != finding.KindWeb {
		t.Errorf("finding kind = %s, want web", f.Kind)
	}
}

package template

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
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

// Only files with the name of a template are read. A folder with such a name
// is none, but what is in it is read.
func TestLoadDirTakesTemplateFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "folder.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.yaml", "b.yml", "C.YAML", "folder.yaml/d.yaml", "e.json", "f.zip", "yaml"} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(httpTmpl), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmpls, loaded, err := LoadDir(dir)
	if err != nil || len(tmpls) != 4 || loaded.Files != 4 || loaded.Refused != 0 {
		t.Errorf("LoadDir = %d templates, %+v, %v; want 4 files, none refused", len(tmpls), loaded, err)
	}
}

// A link to a template is not followed and not counted.
func TestLoadDirFollowsNoLink(t *testing.T) {
	outside, dir := filepath.Join(t.TempDir(), "outside.yaml"), t.TempDir()
	if err := os.WriteFile(outside, []byte(httpTmpl), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.yaml")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("this Windows makes no links")
		}
		t.Fatal(err)
	}
	tmpls, loaded, err := LoadDir(dir)
	if err != nil || len(tmpls) != 0 || loaded.Files != 0 || loaded.Refused != 0 {
		t.Errorf("LoadDir = %d templates, %+v, %v; want nothing read", len(tmpls), loaded, err)
	}
}

// A folder or a file that cannot be read is named, and the rest is still read.
func TestLoadDirNamesWhatItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a mode stops neither Windows nor root")
	}
	dir := t.TempDir()
	for _, name := range []string{"closed.yaml", "open.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(httpTmpl), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "a-folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"closed.yaml", "a-folder"} {
		p := filepath.Join(dir, name)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
	}
	tmpls, loaded, err := LoadDir(dir)
	if err != nil || len(tmpls) != 1 || loaded.Files != 2 || loaded.Refused != 2 {
		t.Errorf("LoadDir = %d templates, %+v, %v; want the open one, and two refused", len(tmpls), loaded, err)
	}
	if want := []Refusal{{"a-folder", "it cannot be read"}, {"closed.yaml", "it cannot be read"}}; !slices.Equal(loaded.RefusedFiles, want) {
		t.Errorf("refused = %q, want %q", loaded.RefusedFiles, want)
	}
}

// Only the folder itself ends the load when it cannot be read. One below it
// whose path sorts before "." does not.
func TestLoadDirGoesOnAfterAFolderBelowTheCurrentOne(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a mode stops neither Windows nor root")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "open.yaml"), []byte(httpTmpl), 0o644); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(dir, "-folder")
	if err := os.Mkdir(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o755) })
	t.Chdir(dir)
	tmpls, loaded, err := LoadDir(".")
	if err != nil || len(tmpls) != 1 || !slices.Equal(loaded.RefusedFiles, []Refusal{{"-folder", "it cannot be read"}}) {
		t.Errorf("LoadDir = %d templates, %+v, %v; want one, and -folder refused", len(tmpls), loaded, err)
	}
}

// The reason for a file that is no YAML holds no text of the file.
func TestLoadDirRepeatsNoTextOfAFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("id: [some text\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, loaded, err := LoadDir(dir)
	if err != nil || !slices.Equal(loaded.RefusedFiles, []Refusal{{"bad.yaml", "it does not parse"}}) {
		t.Errorf("refused = %q, %v", loaded.RefusedFiles, err)
	}
}

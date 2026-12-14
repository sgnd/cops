package engine

import (
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The core makes no network call and starts no other program: telemetry is
// off because there is no way to send it. This test reads the imports of
// every non-test file of the package and fails on a package that could.
func TestCoreImportsNoNetworkOrProcess(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	n := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		n++
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if forbiddenImport(path) {
				t.Errorf("%s imports %s; the engine core makes no network call and starts no program", name, path)
			}
		}
	}
	if n == 0 {
		t.Fatal("no source file read")
	}
}

func forbiddenImport(path string) bool {
	switch {
	case path == "os/exec", path == "syscall", path == "plugin", path == "unsafe",
		path == "net", strings.HasPrefix(path, "net/"),
		strings.HasPrefix(path, "golang.org/x/sys/"):
		return true
	}
	return false
}

func TestForbiddenImport(t *testing.T) {
	for _, p := range []string{"os/exec", "net/http", "net", "net/url", "syscall"} {
		if !forbiddenImport(p) {
			t.Errorf("%s is allowed", p)
		}
	}
	for _, p := range []string{"context", "sync", "github.com/sgnd/cops/internal/finding", "network"} {
		if forbiddenImport(p) {
			t.Errorf("%s is refused", p)
		}
	}
}

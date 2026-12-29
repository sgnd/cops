package egress_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// dialAPIs are the standard-library calls that open an outbound connection.
// A package that reaches one of them dials a host itself, around the egress
// guard. tls.Client and tls.Server wrap a connection that is already open, so
// they are not here; net.Listen accepts, it does not dial.
var dialAPIs = map[string]map[string]bool{
	"net": {
		"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true,
		"DialIP": true, "DialUnix": true, "Dialer": true,
	},
	"net/http": {
		"Get": true, "Head": true, "Post": true, "PostForm": true,
		"Client": true, "Transport": true, "DefaultClient": true, "DefaultTransport": true,
	},
	"crypto/tls": {"Dial": true, "DialWithDialer": true},
}

// allowedToDial are the package directories, relative to the module root, that
// may open a connection. Only internal/egress holds the base dialer every red
// engine goes through. internal/advisory is the one other exception: it
// fetches public advisory data from fixed sources for `cops update --data`,
// with its own same-host redirect guard, and reaches no user-named target, so
// it is not part of the red egress path the guard protects.
var allowedToDial = map[string]bool{
	"internal/egress":   true,
	"internal/advisory": true,
}

// TestOnlyEgressDials fails if any production package outside the allow list
// opens an outbound connection by itself. A future dialer that bypasses the
// egress guard then fails the build, instead of quietly reaching a host the
// person did not grant.
func TestOnlyEgressDials(t *testing.T) {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test's own path")
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(self))) // internal/egress -> internal -> module root
	fset := token.NewFileSet()
	var bad []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", ".git":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if allowedToDial[filepath.ToSlash(filepath.Dir(rel))] {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		// Map each local import name to its path, so an alias cannot hide a
		// dialer and a local variable named like a package cannot trip it.
		imports := map[string]string{}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			name := p[strings.LastIndex(p, "/")+1:]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			imports[name] = p
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if names := dialAPIs[imports[id.Name]]; names != nil && names[sel.Sel.Name] {
				bad = append(bad, rel+": "+imports[id.Name]+"."+sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bad {
		t.Errorf("a dialer outside the egress guard: %s — route the connection through egress.Guard(egress.Dialer(...), scope)", b)
	}
}

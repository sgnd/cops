package openfile

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRegularFilesAreRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, open := range map[string]func() (*os.File, error){
		"Open":      func() (*os.File, error) { return Open(p) },
		"In":        func() (*os.File, error) { return In(root, "f") },
		"Regular":   func() (*os.File, error) { f, _, err := Regular(p); return f, err },
		"RegularIn": func() (*os.File, error) { f, _, err := RegularIn(root, "f"); return f, err },
	} {
		f, err := open()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		b, err := io.ReadAll(f)
		f.Close()
		if string(b) != "fake" || err != nil {
			t.Errorf("%s read %q, %v", name, b, err)
		}
	}
	if _, _, err := Regular(dir); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a folder = %v, want %v", err, ErrNotRegular)
	}
	if _, _, err := RegularIn(root, "."); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a folder below a root = %v, want %v", err, ErrNotRegular)
	}
	if r, err := Root(dir); err != nil {
		t.Errorf("Root = %v", err)
	} else {
		r.Close()
	}
	if _, err := Root(p); !errors.Is(err, ErrNotFolder) {
		t.Errorf("Root of a file = %v, want %v", err, ErrNotFolder)
	}
	if _, _, err := Regular(filepath.Join(dir, "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file = %v, want %v", err, os.ErrNotExist)
	}
}

// The packages that read the folder a check is asked about, and the advisory
// data, open files through this package and in no other way.
func TestFilesAreOpenedHere(t *testing.T) {
	for _, dir := range []string{"engine/config", "engine/dependency", "engine/secret", "engine/template", "githistory", "advisory"} {
		files, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(dir), "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d files, %v", dir, len(files), err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			imports := map[string]bool{}
			for _, i := range f.Imports {
				p, err := strconv.Unquote(i.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				imports[p[strings.LastIndex(p, "/")+1:]] = true
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg := "" // a method
				if id, ok := sel.X.(*ast.Ident); ok && imports[id.Name] {
					pkg = id.Name
				}
				opens := sel.Sel.Name == "Open" && len(call.Args) > 0 || sel.Sel.Name == "OpenFile" || sel.Sel.Name == "OpenRoot" || sel.Sel.Name == "ReadFile"
				if opens && (pkg == "" || pkg == "os") || pkg == "zip" && sel.Sel.Name == "OpenReader" {
					t.Errorf("%s: %s opens a file; use package openfile", fset.Position(call.Pos()), sel.Sel.Name)
				}
				return true
			})
		}
	}
}

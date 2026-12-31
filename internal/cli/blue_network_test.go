package cli

import (
	"errors"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	gotypes "go/types"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	advisoryPkg  = "github.com/sgnd/cops/internal/advisory"
	exposurePkg  = "github.com/sgnd/cops/internal/engine/exposure"
	templatePkg  = "github.com/sgnd/cops/internal/engine/template"
	webPkg       = "github.com/sgnd/cops/internal/engine/web"
	webactivePkg = "github.com/sgnd/cops/internal/engine/webactive"
)

// factsOf are the packages of the red check a blue check may name, and the
// only names it may use of each: engine names, numbers that are limits, and
// the list of port numbers. They word the notes both checks share (counts.go). None of
// them opens a connection; any other name of these packages counts as the
// whole package.
var factsOf = map[string][]string{
	exposurePkg:  {"MaxAddresses", "Name", "Ports"},
	templatePkg:  {"MaxResponse", "Name"},
	webPkg:       {"Name"},
	webactivePkg: {"MaxResponse", "Name"},
}

// A blue check reaches no code that can open a connection, look up a name or
// start a program. The one command that fetches anything for it is cops
// update --data, by advisory.Update: the test follows package advisory name
// by name, so a blue check may ask where the data is and not fetch it.
//
// update and the red check do reach the network, and stand here to show that
// the test sees it when a command does.
func TestBlueCheckReachesNoNetworkCode(t *testing.T) {
	for _, tt := range []struct {
		handler string
		network bool
	}{
		{"runBlueCheck", false},
		{"runUpdate", true},
		{"runRedCheck", true},
	} {
		t.Run(tt.handler, func(t *testing.T) {
			used := namesUsed(t, ".", tt.handler)
			if names := used[advisoryPkg]; len(names) > 0 {
				delete(used, advisoryPkg)
				for p, names := range namesUsed(t, filepath.Join("..", "advisory"), names...) {
					used[p] = append(used[p], names...)
				}
			}
			var pkgs []string
			for p, names := range used {
				facts, ok := factsOf[p]
				if ok && !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(facts, n) }) {
					continue
				}
				pkgs = append(pkgs, p)
			}
			// Each check has engines, so a walk that finds none has lost its way.
			if !slices.ContainsFunc(pkgs, func(p string) bool { return strings.Contains(p, "/internal/engine/") }) {
				t.Fatalf("%s reaches no engine package, only %v", tt.handler, pkgs)
			}
			bad := networkCode(t, pkgs)
			if tt.network && !slices.Contains(bad, "net") {
				t.Errorf("%s uses the network, and the test did not see it: %v", tt.handler, bad)
			}
			if !tt.network && len(bad) > 0 {
				t.Errorf("%s reaches %v; a blue check opens no connection and starts no program", tt.handler, bad)
			}
		})
	}
}

// namesUsed follows the declarations of the package in dir from the ones
// named start, and returns the names they use of every other package, by
// import path. Packages cli and advisory hold code that uses the network
// beside code that does not, so their import lists alone say too much. A
// method counts when it is called by name, not through an interface.
func namesUsed(t *testing.T, dir string, start ...string) map[string][]string {
	t.Helper()
	bp, err := build.ImportDir(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range bp.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	// Only this package's own names are resolved, so what is wrong with the
	// names of the empty packages below is no error here.
	info := &gotypes.Info{Defs: map[*ast.Ident]gotypes.Object{}, Uses: map[*ast.Ident]gotypes.Object{}}
	conf := gotypes.Config{Importer: emptyPackages{}, Error: func(error) {}}
	pkg, _ := conf.Check(bp.Name, fset, files, info)

	decls := map[gotypes.Object]ast.Node{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				decls[info.Defs[d.Name]] = d
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						decls[info.Defs[s.Name]] = s
					case *ast.ValueSpec:
						for _, n := range s.Names {
							decls[info.Defs[n]] = s
						}
					}
				}
			}
		}
	}

	used := map[string][]string{}
	seen := map[gotypes.Object]bool{}
	var follow func(gotypes.Object)
	follow = func(o gotypes.Object) {
		if o == nil || seen[o] || decls[o] == nil {
			return
		}
		seen[o] = true
		ast.Inspect(decls[o], func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := n.X.(*ast.Ident); ok {
					if p, ok := info.Uses[id].(*gotypes.PkgName); ok {
						used[p.Imported().Path()] = append(used[p.Imported().Path()], n.Sel.Name)
					}
				}
			case *ast.Ident:
				follow(info.Uses[n])
			}
			return true
		})
	}
	for _, name := range start {
		o := pkg.Scope().Lookup(name)
		if o == nil {
			t.Fatalf("package %s declares no %s", bp.Name, name)
		}
		follow(o)
	}
	return used
}

// emptyPackages gives every import a package with nothing in it.
type emptyPackages struct{}

func (emptyPackages) Import(p string) (*gotypes.Package, error) {
	pkg := gotypes.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

// networkCode returns what pkgs and everything they import have that can
// open a connection or start a program. In the standard library that is
// package net, which every other network package imports, os/exec and
// plugin. Other code can do it with a system call of its own, so a package
// outside the standard library that imports syscall, unsafe, C or
// golang.org/x/sys is returned as well.
func networkCode(t *testing.T, pkgs []string) []string {
	t.Helper()
	args := append([]string{"list", "-deps", "-f", `{{.ImportPath}} {{.Standard}} {{join .Imports " "}}`, "--"}, pkgs...)
	b, err := exec.Command("go", args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("go list: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	var bad []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			t.Fatalf("go list: cannot read the line %q", line)
		}
		name, standard, imports := f[0], f[1] == "true", f[2:]
		if standard {
			if name == "net" || name == "os/exec" || name == "plugin" {
				bad = append(bad, name)
			}
			continue
		}
		for _, i := range imports {
			if i == "syscall" || i == "unsafe" || i == "C" || strings.HasPrefix(i, "golang.org/x/sys/") {
				bad = append(bad, name+" (imports "+i+")")
			}
		}
	}
	return bad
}

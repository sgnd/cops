package ratebudget_test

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

// paceAPIs are the standard-library calls an engine would reach for to pace or
// count its own requests: a ticker, a tick channel, or a sleep between
// requests. A network engine that uses one of these bounds its own sending,
// around the one shared budget. Per-request and whole-run timeouts are a
// different job (they bound how long one request may take, not how fast or how
// many requests go out), so time.NewTimer, time.After and context deadlines
// are not here — the budget hands those back from Acquire.
var paceAPIs = map[string]map[string]bool{
	"time": {"Tick": true, "NewTicker": true, "Sleep": true},
}

// paceImports are third-party rate limiters. An engine that imports one paces
// itself instead of asking the shared budget.
var paceImports = map[string]bool{
	"golang.org/x/time/rate": true,
}

// enginePaceExempt are engine package directories, relative to the module
// root, that may pace or sleep for a reason other than throttling outbound
// requests. None today. Add a directory here only with a comment that says why
// its sleep or ticker is not request pacing — and prefer the shared budget.
var enginePaceExempt = map[string]bool{}

// TestOnlyRateBudgetPaces fails if a network engine paces or counts its own
// outbound requests instead of acquiring a slot from internal/ratebudget. It
// walks the engine packages (internal/engine/...) and reports any ticker,
// tick, request-level sleep, or third-party rate limiter found in production
// code.
//
// The one place that decides how fast and how much cops sends is this package;
// an engine asks it with ratebudget.Budget.Acquire before each request. This
// guard keeps a future engine (or a rebase of today's template engine, which
// still carries its own 20 req/s ticker) from quietly rolling its own pacing
// again. It is expected to fail against an engine that has not yet adopted the
// budget; it passes once every engine paces through here.
func TestOnlyRateBudgetPaces(t *testing.T) {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test's own path")
	}
	// internal/ratebudget -> internal -> module root
	root := filepath.Dir(filepath.Dir(filepath.Dir(self)))
	engineRoot := filepath.Join(root, "internal", "engine")
	fset := token.NewFileSet()
	var bad []string
	err := filepath.WalkDir(engineRoot, func(path string, d fs.DirEntry, err error) error {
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
		if enginePaceExempt[filepath.ToSlash(filepath.Dir(rel))] {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		// Map each local import name to its path, so an alias cannot hide a
		// pacer and a local variable named like a package cannot trip it.
		imports := map[string]string{}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			name := p[strings.LastIndex(p, "/")+1:]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			imports[name] = p
			if paceImports[p] {
				bad = append(bad, rel+": imports "+p)
			}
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
			if names := paceAPIs[imports[id.Name]]; names != nil && names[sel.Sel.Name] {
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
		t.Errorf("an engine paces its own requests: %s — acquire a slot from internal/ratebudget instead", b)
	}
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/finding"
)

// fake is a test engine. What it does is set by its fields.
type fake struct {
	spec        Spec
	findings    []finding.Finding
	counts      map[Count]int
	folders     []string // Result.Installed
	noEnd       []string // Result.NoEnd
	unsupported []string // Result.Unsupported
	pins        Pins     // Result.Pins
	err         error
	panics      bool
	goexit      bool
	block       bool          // waits for ctx.Done, then returns ctx.Err
	ignore      chan struct{} // ignores ctx and waits for this channel
	delay       time.Duration // slow but returns before its timeout
	running     *atomic.Int32 // counts engines running at once, if set
	peak        *atomic.Int32
	gotRoot     string
	gotKinds    []finding.Kind
	calls       atomic.Int32
}

func (f *fake) Spec() Spec { return f.spec }

func (f *fake) Run(ctx context.Context, t Target) (Result, error) {
	f.calls.Add(1)
	f.gotRoot, f.gotKinds = t.Root, t.Kinds
	if f.running != nil {
		n := f.running.Add(1)
		defer f.running.Add(-1)
		for {
			p := f.peak.Load()
			if n <= p || f.peak.CompareAndSwap(p, n) {
				break
			}
		}
	}
	switch {
	case f.panics:
		panic("engine broke")
	case f.goexit:
		runtime.Goexit()
	case f.block:
		<-ctx.Done()
		return Result{Findings: f.findings}, ctx.Err()
	case f.ignore != nil:
		<-f.ignore
		return Result{Findings: f.findings}, nil
	case f.delay > 0:
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	return Result{Findings: f.findings, Counts: f.counts, Installed: f.folders, NoEnd: f.noEnd, Unsupported: f.unsupported, Pins: f.pins}, f.err
}

func newFake(name string, kinds ...finding.Kind) *fake {
	return &fake{spec: Spec{Name: name, Kinds: kinds}}
}

// secretOf is a valid secret finding found by the engine called name.
func secretOf(t *testing.T, name, file string) finding.Finding {
	t.Helper()
	f, err := finding.NewSecret(finding.SecretKey{1}, "aws-key", file, 3, []byte("fake-test-value-"+file))
	if err != nil {
		t.Fatal(err)
	}
	f.Engines = []string{name}
	f.Severity, f.Confidence = finding.SeverityHigh, finding.ConfidenceHigh
	return f
}

func mustNew(t *testing.T, workers int, engines ...Engine) *Runner {
	t.Helper()
	r, err := New(workers, engines...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func run(t *testing.T, r *Runner, opt Options) Report {
	t.Helper()
	if opt.Root == "" {
		opt.Root = "."
	}
	rep, err := r.Run(context.Background(), opt)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func kindOf(t *testing.T, rep Report, k finding.Kind) KindReport {
	t.Helper()
	for _, kr := range rep.Kinds {
		if kr.Kind == k {
			return kr
		}
	}
	t.Fatalf("kind %s is not in the report", k)
	return KindReport{}
}

func only(k ...finding.Kind) Options { return Options{Root: ".", Only: k} }

func TestOKEngineIsOKAndItsFindingsAreKept(t *testing.T) {
	e := newFake("fake-secret", finding.KindSecret)
	e.findings = []finding.Finding{secretOf(t, "fake-secret", "a.env")}
	rep := run(t, mustNew(t, 2, e), only(finding.KindSecret))
	kr := kindOf(t, rep, finding.KindSecret)
	if kr.Status != StatusOK || kr.Reason != "" {
		t.Errorf("secret = %s %q, want ok", kr.Status, kr.Reason)
	}
	if len(rep.Findings) != 1 {
		t.Errorf("findings = %d, want 1", len(rep.Findings))
	}
	if rep.Failed() {
		t.Error("Failed() = true for an ok run")
	}
	if e.gotRoot != "." || !slices.Equal(e.gotKinds, []finding.Kind{finding.KindSecret}) {
		t.Errorf("engine got root %q kinds %v", e.gotRoot, e.gotKinds)
	}
}

func TestFailures(t *testing.T) {
	bad := secretOf(t, "x", "a.env")
	bad.Title = "the value is hunter2"
	foreign := secretOf(t, "someone-else", "a.env")
	code := secretOf(t, "x", "a.env")
	code.Kind = finding.KindCode
	waived := secretOf(t, "x", "a.env")
	waived.Status = finding.StatusWaived
	fixed := secretOf(t, "x", "a.env")
	fixed.Status = finding.StatusFixed
	known := secretOf(t, "x", "a.env")
	known.Status = finding.StatusKnown
	seen := secretOf(t, "x", "a.env")
	seen.FirstSeen = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	last := secretOf(t, "x", "a.env")
	last.LastSeen = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		setup  func(e *fake)
		reason Reason
	}{
		{"error", func(e *fake) { e.err = errors.New("open /home/user/secret: denied") }, ReasonError},
		{"no target", func(e *fake) { e.err = fmt.Errorf("nowhere.invalid: %w", ErrNoTarget) }, ReasonNoTarget},
		{"error with findings", func(e *fake) {
			e.err = errors.New("half way")
			e.findings = []finding.Finding{secretOf(t, "x", "a.env")}
		}, ReasonError},
		{"panic", func(e *fake) { e.panics = true }, ReasonPanic},
		{"goexit", func(e *fake) { e.goexit = true }, ReasonPanic},
		{"timeout", func(e *fake) { e.block = true }, ReasonTimeout},
		{"finding not valid", func(e *fake) { e.findings = []finding.Finding{bad} }, ReasonBadFinding},
		{"finding of another engine", func(e *fake) { e.findings = []finding.Finding{foreign} }, ReasonBadFinding},
		{"finding of a kind not asked for", func(e *fake) { e.findings = []finding.Finding{code} }, ReasonBadFinding},
		// Status and times belong to history and waivers, never to an engine.
		{"finding waived", func(e *fake) { e.findings = []finding.Finding{waived} }, ReasonBadFinding},
		{"finding fixed", func(e *fake) { e.findings = []finding.Finding{fixed} }, ReasonBadFinding},
		{"finding known", func(e *fake) { e.findings = []finding.Finding{known} }, ReasonBadFinding},
		{"finding with first seen", func(e *fake) { e.findings = []finding.Finding{seen} }, ReasonBadFinding},
		{"finding with last seen", func(e *fake) { e.findings = []finding.Finding{last} }, ReasonBadFinding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newFake("x", finding.KindSecret)
			tt.setup(e)
			opt := only(finding.KindSecret)
			// Only the timeout case runs short; the others must not
			// depend on how busy the machine is.
			opt.Timeout = time.Minute
			if tt.reason == ReasonTimeout {
				opt.Timeout = 20 * time.Millisecond
			}
			rep := run(t, mustNew(t, 1, e), opt)
			kr := kindOf(t, rep, finding.KindSecret)
			if kr.Status != StatusFailed || kr.Reason != tt.reason {
				t.Errorf("secret = %s %q, want failed %q", kr.Status, kr.Reason, tt.reason)
			}
			if len(kr.Engines) != 1 || kr.Engines[0].Status != StatusFailed || kr.Engines[0].Reason != tt.reason {
				t.Errorf("engines = %+v", kr.Engines)
			}
			if !rep.Failed() {
				t.Error("Failed() = false with a failed engine")
			}
			if len(rep.Findings) != 0 {
				t.Errorf("a failed engine's findings were kept: %d", len(rep.Findings))
			}
		})
	}
}

// An engine's error text can hold a path or other input; it never reaches
// the report.
func TestErrorTextIsNeverInTheReport(t *testing.T) {
	e := newFake("x", finding.KindSecret)
	e.err = errors.New("open /home/user/hunter2: denied")
	rep := run(t, mustNew(t, 1, e), only(finding.KindSecret))
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("report holds the error text: %s", b)
	}
}

// An engine may name a cause of the closed list and the file it stopped at.
// Any other reason, or a path that is not below the scan root, is dropped,
// and the kind is failed all the same.
func TestFailureNamesItsCauseAndFile(t *testing.T) {
	for _, tt := range []struct {
		name       string
		reason     Reason
		file       string
		wantReason Reason
		wantFile   string
	}{
		{"a cause and a file", ReasonLockfile, "web/go.mod", ReasonLockfile, "web/go.mod"},
		{"a cause alone", ReasonDataEmpty, "", ReasonDataEmpty, ""},
		{"text that is not in the list", "hunter2", "web/go.mod", ReasonError, ""},
		{"a reason of the runner", ReasonNotAsked, "", ReasonError, ""},
		{"a path out of the root", ReasonLockfile, "../hunter2", ReasonLockfile, ""},
		{"an absolute path", ReasonLockfile, "/hunter2", ReasonLockfile, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newFake("x", finding.KindDependency)
			e.err = fmt.Errorf("wrapped: %w", &Failure{Err: errors.New("hunter2"), Reason: tt.reason, File: tt.file})
			rep := run(t, mustNew(t, 1, newFake("a-good", finding.KindDependency), e), only(finding.KindDependency))
			kr := kindOf(t, rep, finding.KindDependency)
			if kr.Status != StatusFailed || kr.Reason != tt.wantReason || kr.File != tt.wantFile || !rep.Failed() {
				t.Errorf("dependency = %s %q %q, want failed %q %q", kr.Status, kr.Reason, kr.File, tt.wantReason, tt.wantFile)
			}
		})
	}
}

func TestKindWithNoEngineIsFailed(t *testing.T) {
	rep := run(t, mustNew(t, 1), only(finding.KindCode))
	kr := kindOf(t, rep, finding.KindCode)
	if kr.Status != StatusFailed || kr.Reason != ReasonNoEngine || len(kr.Engines) != 0 {
		t.Errorf("code = %+v, want failed with no engine", kr)
	}
	if !rep.Failed() {
		t.Error("Failed() = false for a kind with no engine")
	}
}

func TestNetworkEngineIsSkippedOffline(t *testing.T) {
	e := newFake("tls-probe", finding.KindTLS)
	e.spec.Network = true
	local := newFake("local", finding.KindSecret)
	opt := only(finding.KindTLS, finding.KindSecret)
	opt.Offline = true
	rep := run(t, mustNew(t, 1, e, local), opt)
	kr := kindOf(t, rep, finding.KindTLS)
	if kr.Status != StatusSkipped || kr.Reason != ReasonOffline {
		t.Errorf("tls = %s %q, want skipped offline", kr.Status, kr.Reason)
	}
	if e.calls.Load() != 0 {
		t.Error("a network engine ran offline")
	}
	if rep.Failed() {
		t.Error("Failed() = true for a run with an ok kind and an offline skip")
	}
	// With nothing left that ran, nothing was checked: that is not clean.
	rep = run(t, mustNew(t, 1, e), Options{Root: ".", Only: []finding.Kind{finding.KindTLS}, Offline: true})
	if !rep.Failed() {
		t.Error("Failed() = false for a run that checked nothing")
	}
	// Online it runs.
	rep = run(t, mustNew(t, 1, e), only(finding.KindTLS))
	if kr := kindOf(t, rep, finding.KindTLS); kr.Status != StatusOK {
		t.Errorf("tls online = %s, want ok", kr.Status)
	}
}

// A kind is ok only when every engine of it is ok.
func TestKindStatusIsTheWorstOfItsEngines(t *testing.T) {
	good := newFake("a-good", finding.KindDependency)
	broke := newFake("b-broke", finding.KindDependency)
	broke.err = errors.New("x")
	online := newFake("c-online", finding.KindDependency)
	online.spec.Network = true

	opt := only(finding.KindDependency)
	opt.Offline = true
	rep := run(t, mustNew(t, 3, good, broke, online), opt)
	kr := kindOf(t, rep, finding.KindDependency)
	if kr.Status != StatusFailed || kr.Reason != ReasonError {
		t.Errorf("dependency = %s %q, want failed", kr.Status, kr.Reason)
	}
	var names []string
	for _, er := range kr.Engines {
		names = append(names, er.Name+"="+string(er.Status))
	}
	want := []string{"a-good=ok", "b-broke=failed", "c-online=skipped"}
	if !slices.Equal(names, want) {
		t.Errorf("engines = %v, want %v", names, want)
	}

	rep = run(t, mustNew(t, 3, good, online), opt)
	if kr := kindOf(t, rep, finding.KindDependency); kr.Status != StatusSkipped || kr.Reason != ReasonOffline {
		t.Errorf("ok plus offline = %s %q, want skipped offline", kr.Status, kr.Reason)
	}
}

func TestSlowButInTimeIsOK(t *testing.T) {
	e := newFake("slow", finding.KindCode)
	e.delay = 30 * time.Millisecond
	opt := only(finding.KindCode)
	opt.Timeout = 5 * time.Second
	rep := run(t, mustNew(t, 1, e), opt)
	if kr := kindOf(t, rep, finding.KindCode); kr.Status != StatusOK {
		t.Errorf("code = %s %q, want ok", kr.Status, kr.Reason)
	}
}

// One engine's timeout does not touch another's result.
func TestTimeoutIsPerEngine(t *testing.T) {
	stuck := newFake("stuck", finding.KindCode)
	stuck.block = true
	quick := newFake("quick", finding.KindSecret)
	opt := only(finding.KindCode, finding.KindSecret)
	opt.Timeout = 500 * time.Millisecond // the quick engine returns at once
	rep := run(t, mustNew(t, 2, stuck, quick), opt)
	if kr := kindOf(t, rep, finding.KindCode); kr.Status != StatusFailed || kr.Reason != ReasonTimeout {
		t.Errorf("code = %s %q", kr.Status, kr.Reason)
	}
	if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusOK {
		t.Errorf("secret = %s %q", kr.Status, kr.Reason)
	}
}

func TestCanceledRunIsFailed(t *testing.T) {
	e := newFake("x", finding.KindSecret)
	e.block = true
	r := mustNew(t, 1, e)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := r.Run(ctx, only(finding.KindSecret))
	if err != nil {
		t.Fatal(err)
	}
	if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusFailed || kr.Reason != ReasonCanceled {
		t.Errorf("secret = %s %q, want failed canceled", kr.Status, kr.Reason)
	}
}

// waitGoroutines waits until the number of goroutines is back to at most
// n, and fails if it is not within two seconds.
func waitGoroutines(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > n {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines = %d, want at most %d", runtime.NumGoroutine(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNoGoroutineIsLeftAfterATimeout(t *testing.T) {
	before := runtime.NumGoroutine()
	e := newFake("x", finding.KindSecret)
	e.block = true
	opt := only(finding.KindSecret)
	opt.Timeout = 10 * time.Millisecond
	for range 5 {
		run(t, mustNew(t, 2, e), opt)
	}
	waitGoroutines(t, before)
}

// An engine that ignores its context is reported failed at its timeout. It
// keeps its goroutine only until it returns, and what it returns late is
// dropped.
func TestEngineThatIgnoresItsContext(t *testing.T) {
	old := stopGrace
	stopGrace = 20 * time.Millisecond
	t.Cleanup(func() { stopGrace = old })
	before := runtime.NumGoroutine()
	e := newFake("deaf", finding.KindSecret)
	e.ignore = make(chan struct{})
	e.findings = []finding.Finding{secretOf(t, "deaf", "a.env")}
	opt := only(finding.KindSecret)
	opt.Timeout = 10 * time.Millisecond
	rep := run(t, mustNew(t, 1, e), opt)
	if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusFailed || kr.Reason != ReasonTimeout {
		t.Errorf("secret = %s %q, want failed timeout", kr.Status, kr.Reason)
	}
	if len(rep.Findings) != 0 {
		t.Error("late findings were kept")
	}
	close(e.ignore)
	waitGoroutines(t, before)
}

func TestWorkersAreBounded(t *testing.T) {
	var running, peak atomic.Int32
	var engines []Engine
	for i := range 6 {
		e := newFake("e"+string(rune('a'+i)), finding.KindSecret)
		e.delay = 20 * time.Millisecond
		e.running, e.peak = &running, &peak
		engines = append(engines, e)
	}
	rep := run(t, mustNew(t, 2, engines...), only(finding.KindSecret))
	if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusOK {
		t.Fatalf("secret = %s %q", kr.Status, kr.Reason)
	}
	if p := peak.Load(); p > 2 || p < 1 {
		t.Errorf("peak engines at once = %d, want 1 or 2", p)
	}
}

// The same finding from two engines is merged into one, with both names.
func TestFindingsAreMergedAcrossEngines(t *testing.T) {
	a := newFake("a", finding.KindSecret)
	b := newFake("b", finding.KindSecret)
	a.findings = []finding.Finding{secretOf(t, "a", "a.env")}
	b.findings = []finding.Finding{secretOf(t, "b", "a.env"), secretOf(t, "b", "b.env")}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindSecret))
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(rep.Findings))
	}
	var merged int
	for _, f := range rep.Findings {
		if slices.Equal(f.Engines, []string{"a", "b"}) {
			merged++
		}
	}
	if merged != 1 {
		t.Errorf("merged findings = %d, want 1: %v", merged, rep.Findings)
	}
}

// A merge error fails both engines: the one that comes second by name
// cannot pass the blame to the first. Their findings that do not conflict
// stay in the report, so an engine cannot hide another's findings by a
// clash.
// The text and the reachable answer of one finding from two engines are
// not the later engine's where the two differ.
func TestALaterEngineDoesNotReplaceText(t *testing.T) {
	a := newFake("a", finding.KindDependency)
	b := newFake("b", finding.KindDependency)
	fa, fb := manyPlaces(t, "a", 1, 1), manyPlaces(t, "b", 1, 1)
	fa.Title, fa.Reachable = "zz the first engine's title", finding.ReachableUnknown
	fb.Title, fb.Reachable = "aa another title", finding.ReachableNo
	a.findings, b.findings = []finding.Finding{fa}, []finding.Finding{fb}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindDependency))
	if len(rep.Findings) != 1 || rep.Findings[0].Title != fa.Title || rep.Findings[0].Reachable != finding.ReachableUnknown {
		t.Errorf("findings = %v", rep.Findings)
	}
}

func TestMergeErrorFailsBothEngines(t *testing.T) {
	a := newFake("a", finding.KindSecret)
	b := newFake("b", finding.KindSecret)
	fa := secretOf(t, "a", "a.env")
	fb := secretOf(t, "b", "a.env")
	fb.Rule = "gh-token" // same ID, another rule: Merge refuses it
	fb.Title = "secret found by rule gh-token"
	other := secretOf(t, "b", "c.env")
	a.findings = []finding.Finding{fa}
	b.findings = []finding.Finding{other, fb}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindSecret))
	kr := kindOf(t, rep, finding.KindSecret)
	if kr.Status != StatusFailed || kr.Reason != ReasonMerge {
		t.Errorf("secret = %s %q, want failed merge", kr.Status, kr.Reason)
	}
	for _, e := range kr.Engines {
		if e.Status != StatusFailed || e.Reason != ReasonMerge {
			t.Errorf("engine %s = %s %q, want failed merge", e.Name, e.Status, e.Reason)
		}
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %d, want a's and b's that does not conflict", len(rep.Findings))
	}
	if f, ok := findingByID(rep, fa.ID); !ok || !slices.Equal(f.Engines, []string{"a"}) || f.Rule != fa.Rule {
		t.Errorf("a's finding = %v", f)
	}
	if f, ok := findingByID(rep, other.ID); !ok || !slices.Equal(f.Engines, []string{"b"}) {
		t.Errorf("b's finding without a conflict is missing: %v", rep.Findings)
	}
}

// Which of two clashing findings of one engine stays does not hang on the
// order the engine gave them in: they are merged by ID and rule.
func TestAClashInOneEngineKeepsTheSameFinding(t *testing.T) {
	fa := secretOf(t, "a", "a.env")
	fb := fa
	fb.Rule = "gh-token" // same ID, another rule: Merge refuses it
	fb.Title = "secret found by rule gh-token"
	for _, order := range [][]finding.Finding{{fa, fb}, {fb, fa}} {
		a := newFake("a", finding.KindSecret)
		a.findings = order
		rep := run(t, mustNew(t, 1, a), only(finding.KindSecret))
		if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusFailed || kr.Reason != ReasonMerge {
			t.Errorf("rules %s, %s: secret = %s %q, want failed merge", order[0].Rule, order[1].Rule, kr.Status, kr.Reason)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Rule != fa.Rule {
			t.Errorf("rules %s, %s: findings = %v, want the %s one", order[0].Rule, order[1].Rule, rep.Findings, fa.Rule)
		}
	}
}

func findingByID(rep Report, id string) (finding.Finding, bool) {
	for _, f := range rep.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return finding.Finding{}, false
}

// An engine cannot waive a finding: one that returns a finding as waived
// fails, and the same finding from another engine stays new.
func TestEngineCannotWaiveAnotherEnginesFinding(t *testing.T) {
	a := newFake("a", finding.KindSecret)
	z := newFake("z", finding.KindSecret)
	waived := secretOf(t, "a", "a.env")
	waived.Status = finding.StatusWaived
	a.findings = []finding.Finding{waived}
	z.findings = []finding.Finding{secretOf(t, "z", "a.env")}
	rep := run(t, mustNew(t, 2, a, z), only(finding.KindSecret))
	kr := kindOf(t, rep, finding.KindSecret)
	if kr.Status != StatusFailed || kr.Reason != ReasonBadFinding {
		t.Errorf("secret = %s %q, want failed bad finding", kr.Status, kr.Reason)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Status != finding.StatusNew || !slices.Equal(rep.Findings[0].Engines, []string{"z"}) {
		t.Errorf("findings = %v, want z's finding, new", rep.Findings)
	}
}

func TestOnlyAndSkip(t *testing.T) {
	sec := newFake("sec", finding.KindSecret, finding.KindCode)
	r := mustNew(t, 2, sec)
	rep := run(t, r, Options{Root: ".", Only: []finding.Kind{finding.KindSecret, finding.KindCode}, Skip: []finding.Kind{finding.KindCode}})
	if kr := kindOf(t, rep, finding.KindCode); kr.Status != StatusSkipped || kr.Reason != ReasonNotAsked {
		t.Errorf("code = %s %q, want skipped not asked", kr.Status, kr.Reason)
	}
	if kr := kindOf(t, rep, finding.KindLicense); kr.Status != StatusSkipped || kr.Reason != ReasonNotAsked {
		t.Errorf("license = %s %q, want skipped not asked", kr.Status, kr.Reason)
	}
	if !slices.Equal(sec.gotKinds, []finding.Kind{finding.KindSecret}) {
		t.Errorf("engine was asked for %v, want only secret", sec.gotKinds)
	}
	// With no Only, every kind is asked for, so kinds with no engine fail.
	rep = run(t, r, Options{Root: ".", Skip: []finding.Kind{finding.KindLicense}})
	if !rep.Failed() {
		t.Error("Failed() = false with kinds that have no engine")
	}
	if kr := kindOf(t, rep, finding.KindLicense); kr.Status != StatusSkipped {
		t.Errorf("license = %s, want skipped", kr.Status)
	}
}

// Every kind is in the report, in the fixed order, engines by name.
func TestReportOrderIsFixed(t *testing.T) {
	z := newFake("z", finding.KindSecret)
	a := newFake("a", finding.KindSecret)
	rep := run(t, mustNew(t, 4, z, a), Options{Root: "."})
	var kinds []finding.Kind
	for _, kr := range rep.Kinds {
		kinds = append(kinds, kr.Kind)
	}
	if !slices.Equal(kinds, finding.Kinds()) {
		t.Errorf("kinds = %v, want %v", kinds, finding.Kinds())
	}
	kr := kindOf(t, rep, finding.KindSecret)
	if len(kr.Engines) != 2 || kr.Engines[0].Name != "a" || kr.Engines[1].Name != "z" {
		t.Errorf("engines = %+v, want a then z", kr.Engines)
	}
}

func TestOptionErrors(t *testing.T) {
	r := mustNew(t, 1)
	tests := []struct {
		name string
		opt  Options
	}{
		{"no root", Options{}},
		{"negative timeout", Options{Root: ".", Timeout: -time.Second}},
		{"unknown kind in only", Options{Root: ".", Only: []finding.Kind{"nope"}}},
		{"unknown kind in skip", Options{Root: ".", Skip: []finding.Kind{"nope"}}},
		{"nothing left", Options{Root: ".", Only: []finding.Kind{finding.KindCode}, Skip: []finding.Kind{finding.KindCode}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := r.Run(context.Background(), tt.opt)
			if err == nil {
				t.Fatal("Run took bad options")
			}
			if strings.Contains(err.Error(), "nope") {
				t.Errorf("error echoes input: %v", err)
			}
		})
	}
}

type panicSpec struct{ fake }

func (*panicSpec) Spec() Spec { panic("spec broke") }

func TestNewRefusesBadEngines(t *testing.T) {
	tests := []struct {
		name    string
		engines []Engine
	}{
		{"nil engine", []Engine{nil}},
		{"bad name", []Engine{newFake("Bad Name", finding.KindSecret)}},
		{"no kinds", []Engine{newFake("x")}},
		{"unknown kind", []Engine{newFake("x", "nope")}},
		{"kind twice", []Engine{newFake("x", finding.KindSecret, finding.KindSecret)}},
		{"name twice", []Engine{newFake("x", finding.KindSecret), newFake("x", finding.KindCode)}},
		{"spec panics", []Engine{&panicSpec{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(1, tt.engines...); err == nil {
				t.Fatal("New took a bad engine")
			} else if strings.Contains(err.Error(), "nope") || strings.Contains(err.Error(), "Bad Name") {
				t.Errorf("error echoes input: %v", err)
			}
		})
	}
}

// NotAsked names the kinds the run did not ask for, and AskedSkipped the
// kinds it asked for and could not check, so a caller cannot take one list
// for the other. A report with a kind in AskedSkipped is not failed, but
// the default gate fails on it; it never fails on a kind in NotAsked.
func TestNotAskedAndAskedSkippedKinds(t *testing.T) {
	e := newFake("tls-probe", finding.KindTLS)
	e.spec.Network = true
	local := newFake("local", finding.KindSecret)
	opt := Options{Root: ".", Only: []finding.Kind{finding.KindSecret, finding.KindTLS}, Offline: true}
	rep := run(t, mustNew(t, 1, e, local), opt)
	if rep.Failed() {
		t.Fatal("Failed() = true")
	}
	if got := rep.AskedSkipped(); !slices.Equal(got, []finding.Kind{finding.KindTLS}) {
		t.Errorf("AskedSkipped() = %v, want only tls", got)
	}
	got := rep.NotAsked()
	if slices.Contains(got, finding.KindTLS) || slices.Contains(got, finding.KindSecret) || len(got) != len(finding.Kinds())-2 {
		t.Errorf("NotAsked() = %v", got)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	// "skipped" keeps its meaning, every kind not checked and not failed;
	// "not_asked" is added, so a reader can tell the two apart.
	if !strings.Contains(string(b), `"skipped":["code",`) || !strings.Contains(string(b), `"tls"`) {
		t.Errorf("json has no skipped list: %s", b)
	}
	var shape struct {
		Skipped  []finding.Kind `json:"skipped"`
		NotAsked []finding.Kind `json:"not_asked"`
	}
	if err := json.Unmarshal(b, &shape); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(shape.NotAsked, got) || !slices.Contains(shape.Skipped, finding.KindTLS) || len(shape.Skipped) != len(finding.Kinds())-1 {
		t.Errorf("json lists = %v and %v", shape.Skipped, shape.NotAsked)
	}
}

// A report that was never filled reads as failed, never as clean.
func TestZeroReportIsFailed(t *testing.T) {
	if !(Report{}).Failed() {
		t.Error("an empty report is not failed")
	}
	all := Report{Kinds: []KindReport{{Kind: finding.KindSecret, Status: StatusSkipped, Reason: ReasonNotAsked}}}
	if !all.Failed() {
		t.Error("a report with nothing checked is not failed")
	}
}

func TestReportJSONShape(t *testing.T) {
	e := newFake("x", finding.KindSecret)
	rep := run(t, mustNew(t, 1, e), only(finding.KindSecret))
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Failed  bool     `json:"failed"`
		Skipped []string `json:"skipped"`
		Kinds   []struct {
			Kind    string `json:"kind"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Engines []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
				Reason string `json:"reason"`
			} `json:"engines"`
		} `json:"kinds"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Failed || len(got.Kinds) != len(finding.Kinds()) || got.Findings == nil || len(got.Skipped) != len(finding.Kinds())-1 {
		t.Errorf("shape = %s", b)
	}
	if !strings.Contains(string(b), `{"kind":"secret","status":"ok","reason":"","counts":{},"engines":[{"name":"x","status":"ok","reason":"","counts":{}}]}`) {
		t.Errorf("secret row = %s", b)
	}
	if !strings.Contains(string(b), `{"kind":"code","status":"skipped","reason":"not asked for in this run","counts":{},"engines":[]}`) {
		t.Errorf("code row = %s", b)
	}
}

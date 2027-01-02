package engine

import (
	"cmp"
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sgnd/cops/internal/finding"
)

// DefaultTimeout is the time each engine has when Options.Timeout is zero.
const DefaultTimeout = 10 * time.Minute

// DefaultWorkers is the number of engines that run at once when New is
// given zero or less.
const DefaultWorkers = 4

// stopGrace is how long a run waits, after an engine's context is done, for
// the engine to return before it reports the engine and moves on.
var stopGrace = 2 * time.Second

// nameRe is the shape of an engine name; it is the shape finding.Validate
// takes for the names in a finding's Engines.
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Runner runs a fixed set of engines. It is safe for use by several
// goroutines at once; each Run is independent.
type Runner struct {
	engines []registered // sorted by name
	workers int
}

type registered struct {
	spec   Spec
	engine Engine
}

// Options are what a caller asks of one run.
type Options struct {
	Root    string         // the scan root; required
	Only    []finding.Kind // the kinds to check; empty means every kind
	Skip    []finding.Kind // kinds to leave out of Only
	Offline bool           // make no network call: engines that need it are skipped
	Timeout time.Duration  // per engine; zero means DefaultTimeout
}

// New checks the engines and returns a runner that runs at most workers
// of them at once. Its errors are fixed text and never hold a name or a
// kind from an engine.
func New(workers int, engines ...Engine) (*Runner, error) {
	if workers <= 0 {
		workers = DefaultWorkers
	}
	r := &Runner{workers: workers}
	names := map[string]bool{}
	for _, e := range engines {
		if e == nil {
			return nil, errors.New("engine: an engine is nil")
		}
		s, err := specOf(e)
		if err != nil {
			return nil, err
		}
		if names[s.Name] {
			return nil, errors.New("engine: two engines have the same name")
		}
		names[s.Name] = true
		r.engines = append(r.engines, registered{s, e})
	}
	slices.SortFunc(r.engines, func(a, b registered) int { return cmp.Compare(a.spec.Name, b.spec.Name) })
	return r, nil
}

// specOf reads and checks an engine's Spec, and keeps a copy of it.
func specOf(e Engine) (s Spec, err error) {
	defer func() {
		if recover() != nil {
			s, err = Spec{}, errors.New("engine: an engine's Spec panicked")
		}
	}()
	s = e.Spec()
	s.Kinds = slices.Clone(s.Kinds)
	if !nameRe.MatchString(s.Name) {
		return Spec{}, errors.New("engine: an engine name has the wrong shape")
	}
	if len(s.Kinds) == 0 {
		return Spec{}, errors.New("engine: an engine covers no kind")
	}
	seen := map[finding.Kind]bool{}
	for _, k := range s.Kinds {
		if _, err := finding.ParseKind(string(k)); err != nil {
			return Spec{}, errors.New("engine: an engine covers a kind that is not in the list")
		}
		if seen[k] {
			return Spec{}, errors.New("engine: an engine names a kind twice")
		}
		seen[k] = true
	}
	return s, nil
}

// asked returns which kinds of the closed list the run checks.
func asked(opt Options) (map[finding.Kind]bool, error) {
	for _, k := range slices.Concat(opt.Only, opt.Skip) {
		if _, err := finding.ParseKind(string(k)); err != nil {
			return nil, errors.New("engine: a kind in only or skip is not in the list")
		}
	}
	want := map[finding.Kind]bool{}
	for _, k := range finding.Kinds() {
		if (len(opt.Only) == 0 || slices.Contains(opt.Only, k)) && !slices.Contains(opt.Skip, k) {
			want[k] = true
		}
	}
	if len(want) == 0 {
		return nil, errors.New("engine: only and skip leave no kind to check")
	}
	return want, nil
}

// job is one engine's part of a run.
type job struct {
	reg         registered
	target      Target
	status      Status
	reason      Reason
	file        string // what the engine stopped at, if it said (Failure)
	findings    []finding.Finding
	counts      map[Count]int // set for an engine that returned valid counts
	installed   []string      // the folders passed over as installed, sorted
	noEnd       []string      // the advisories left out, sorted
	unsupported []string      // the files not read, sorted
	pins        Pins          // Result.Pins
	stopped     Stop          // the limit the engine stopped at, if it did
	forbidden   bool          // only 403 pages answered its checks (Result.Forbidden)
}

// Run runs the engines that cover the kinds asked for and reports every
// kind. It returns an error only for options it cannot use; anything that
// goes wrong in an engine is a failed kind in the report.
//
// Run returns at most stopGrace after each engine's timeout, also for an
// engine that ignores its context. Such an engine is failed, but Go cannot
// stop a goroutine from outside: one that never returns leaks a goroutine
// per run and runs on beside later engines, above the worker bound.
func (r *Runner) Run(ctx context.Context, opt Options) (Report, error) {
	if opt.Root == "" {
		return Report{}, errors.New("engine: the scan root is empty")
	}
	if opt.Timeout < 0 {
		return Report{}, errors.New("engine: the timeout is negative")
	}
	if opt.Timeout == 0 {
		opt.Timeout = DefaultTimeout
	}
	want, err := asked(opt)
	if err != nil {
		return Report{}, err
	}

	var runs []*job
	for _, reg := range r.engines {
		var kinds []finding.Kind
		for _, k := range reg.spec.Kinds {
			if want[k] {
				kinds = append(kinds, k)
			}
		}
		if len(kinds) == 0 {
			continue
		}
		ru := &job{reg: reg, target: Target{Root: opt.Root, Kinds: kinds, Offline: opt.Offline, Timeout: opt.Timeout}}
		if reg.spec.Network && opt.Offline {
			ru.status, ru.reason = StatusSkipped, ReasonOffline
		}
		runs = append(runs, ru)
	}
	r.runAll(ctx, runs)
	set := mergeAll(runs)
	return report(want, runs, set), nil
}

// runAll runs every job that is not yet decided, at most r.workers at once,
// and returns when each has a status.
func (r *Runner) runAll(ctx context.Context, runs []*job) {
	slots := make(chan struct{}, r.workers)
	var wg sync.WaitGroup
	for _, ru := range runs {
		if ru.status != "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				ru.status, ru.reason = StatusFailed, ReasonCanceled
				return
			}
			defer func() { <-slots }()
			ru.runEngine(ctx)
		}()
	}
	wg.Wait()
}

// outcome is how an engine's Run returned.
type outcome struct {
	res      Result
	err      error
	returned bool // false after a panic or runtime.Goexit
}

// runEngine runs one engine under its own timeout and sets the status.
//
// The engine runs in its own goroutine so that a timeout is reported on
// time even when the engine does not watch its context. After the timeout
// the job waits stopGrace for the engine to return, then reports it failed
// and frees its slot. An engine that still has not returned keeps its
// goroutine until it does, and one that never returns leaks that goroutine
// for the life of the process, once per run; the next job can then run
// beside it, above the worker bound. When it returns, it exits at once,
// since the result channel has room for its one send, and what it returned
// is dropped.
func (ru *job) runEngine(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, ru.target.Timeout)
	defer cancel()
	done := make(chan outcome, 1)
	t := ru.target
	t.Kinds = slices.Clone(t.Kinds)
	go func() {
		var o outcome
		defer func() {
			_ = recover() // a panic is a failed engine; its value may hold input
			done <- o
		}()
		o.res, o.err = ru.reg.engine.Run(ctx, t)
		o.returned = true
	}()

	var o outcome
	select {
	case o = <-done:
	case <-ctx.Done():
		// Give an engine that watches its context the time to stop, so it
		// is done when Run returns. Its result is used only when it says
		// that it stopped at a limit.
		stop := time.NewTimer(stopGrace)
		select {
		case o = <-done:
		case <-stop.C:
		}
		stop.Stop()
	}
	saidStopped := o.returned && o.err == nil && o.res.Stopped != ""
	switch {
	case parent.Err() != nil && !saidStopped:
		ru.status, ru.reason = StatusFailed, ReasonCanceled
	case ctx.Err() != nil && !saidStopped:
		// Also when the engine returned at its deadline: a scan cut short
		// is not a clean scan.
		ru.status, ru.reason = StatusFailed, ReasonTimeout
	case !o.returned:
		ru.status, ru.reason = StatusFailed, ReasonPanic
	case errors.Is(o.err, ErrNoTarget):
		ru.status, ru.reason = StatusFailed, ReasonNoTarget
	case o.err != nil:
		ru.status, ru.reason = StatusFailed, ReasonError
		var f *Failure
		if errors.As(o.err, &f) && slices.Contains(causes, f.Reason) {
			ru.reason = f.Reason
			if belowRoot(f.File) {
				ru.file = f.File
			}
		}
	default:
		fs, ok := ownFindings(o.res.Findings, ru.reg.spec.Name, ru.target.Kinds)
		if !ok {
			ru.status, ru.reason = StatusFailed, ReasonBadFinding
			return
		}
		cs, ok := ownCounts(o.res.Counts)
		if !ok {
			ru.status, ru.reason = StatusFailed, ReasonBadCount
			return
		}
		in, ok := ownInstalled(o.res.Installed)
		if !ok {
			ru.status, ru.reason = StatusFailed, ReasonBadCount
			return
		}
		noEnd, ok := ownNoEnd(o.res.NoEnd)
		if !ok {
			ru.status, ru.reason = StatusFailed, ReasonBadCount
			return
		}
		unsupported, ok := ownInstalled(o.res.Unsupported) // the same rules
		if pins := o.res.Pins; !ok || pins.More < 0 || pins.File != "" && !InstalledFolder(pins.File) {
			ru.status, ru.reason = StatusFailed, ReasonBadCount
			return
		}
		if saidStopped {
			if !slices.Contains(stops, o.res.Stopped) {
				ru.status, ru.reason = StatusFailed, ReasonBadCount
				return
			}
		}
		ru.status, ru.findings, ru.counts, ru.installed, ru.stopped = StatusOK, fs, cs, in, o.res.Stopped
		ru.forbidden, ru.noEnd, ru.unsupported, ru.pins = o.res.Forbidden, noEnd, unsupported, o.res.Pins
	}
}

// ownFindings copies an engine's findings, so the engine cannot change
// them after the check, and says whether every one is fit to come from
// this engine: valid, of a kind asked of it, naming only it, with status
// new and no first-seen or last-seen time. Status and times belong to the
// history of runs and to waivers; an engine that sets them could waive a
// finding with no waiver behind it, as Merge lets waived win.
func ownFindings(in []finding.Finding, name string, kinds []finding.Kind) ([]finding.Finding, bool) {
	fs := make([]finding.Finding, len(in))
	for i, f := range in {
		f.Engines = slices.Clone(f.Engines)
		f.Locations = slices.Clone(f.Locations)
		if f.Validate() != nil || !slices.Contains(kinds, f.Kind) || !slices.Equal(f.Engines, []string{name}) ||
			f.Status != finding.StatusNew || !f.FirstSeen.IsZero() || !f.LastSeen.IsZero() {
			return nil, false
		}
		fs[i] = f
	}
	return fs, true
}

// ownCounts copies an engine's counts and says whether each name is in
// the closed list and each number is zero or more.
func ownCounts(in map[Count]int) (map[Count]int, bool) {
	out := make(map[Count]int, len(in))
	for c, n := range in {
		if !slices.Contains(counts, c) || n < 0 {
			return nil, false
		}
		out[c] = n
	}
	return out, true
}

// ownInstalled copies an engine's folders passed over as installed, sorted,
// and says whether there are at most MaxInstalled, each given once and each
// one InstalledFolder takes.
func ownInstalled(in []string) ([]string, bool) {
	if len(in) > MaxInstalled {
		return nil, false
	}
	out := slices.Clone(in)
	slices.Sort(out)
	for i, p := range out {
		if !InstalledFolder(p) || i > 0 && out[i-1] == p {
			return nil, false
		}
	}
	return out, true
}

// advisoryIDRe is the shape of the ID of an advisory.
var advisoryIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)

// ownNoEnd copies the IDs of the advisories an engine left out, sorted, and
// says whether there are at most MaxNoEnd, each given once and in the shape of
// one.
func ownNoEnd(in []string) ([]string, bool) {
	if len(in) > MaxNoEnd {
		return nil, false
	}
	out := slices.Clone(in)
	slices.Sort(out)
	for i, id := range out {
		if !advisoryIDRe.MatchString(id) || i > 0 && out[i-1] == id {
			return nil, false
		}
	}
	return out, true
}

// InstalledFolder says whether p may stand in Result.Installed: a clean
// slash path below the scan root, in UTF-8. An engine leaves out a folder
// whose name is not, and still counts it.
func InstalledFolder(p string) bool { return belowRoot(p) }

func belowRoot(p string) bool {
	return utf8.ValidString(p) && p != "" && p != "." && p != ".." && !strings.HasPrefix(p, "../") &&
		!path.IsAbs(p) && path.Clean(p) == p
}

// mergeAll merges the findings of the ok jobs into one set, engine by
// engine in name order, each engine's findings by ID and rule. A finding
// that does not merge with one already in the set is left out and fails
// its engine and the engines of the finding it clashed with, so the engine
// that comes second by name cannot put the blame on the first; the other
// findings of each stay, so one engine cannot hide another's findings by a
// clash. A finding whose places were cut at
// finding.MaxLocations counts as capped for each engine that reported it.
func mergeAll(runs []*job) *finding.Set {
	set := &finding.Set{}
	for _, ru := range runs {
		if ru.status != StatusOK {
			continue
		}
		slices.SortStableFunc(ru.findings, func(a, b finding.Finding) int {
			return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Kind, b.Kind))
		})
		for _, f := range ru.findings {
			// Add leaves the set as it was when it refuses a finding.
			if set.Add(f) == nil {
				continue
			}
			ru.status, ru.reason = StatusFailed, ReasonMerge
			if had, ok := set.Get(f.ID); ok {
				for _, other := range runs {
					if slices.Contains(had.Engines, other.reg.spec.Name) {
						other.status, other.reason = StatusFailed, ReasonMerge
					}
				}
			}
		}
		ru.findings = nil
	}
	// A finding whose places were cut at the cap is capped for each engine
	// that reported it: the places it does not list were not shown.
	for _, f := range set.List() {
		if f.MoreLocations == 0 {
			continue
		}
		for _, ru := range runs {
			if ru.counts != nil && slices.Contains(f.Engines, ru.reg.spec.Name) {
				ru.counts[CountCapped]++
			}
		}
	}
	return set
}

// sawAPage reports whether an engine of the web kind got a page that is not a
// refusal: it made requests, and none was refused or stayed without an answer.
// The passive web check is one, and asks for the start page in every run that
// asks for the web kind.
func sawAPage(runs []*job) bool {
	return slices.ContainsFunc(runs, func(ru *job) bool {
		return ru.status == StatusOK && !ru.forbidden && ru.stopped == "" && slices.Contains(ru.target.Kinds, finding.KindWeb) &&
			ru.counts[CountRequests] > 0 && ru.counts[CountRefused]+ru.counts[CountUnreadable]+ru.counts[CountNotSeen]+ru.counts[CountNoAnswer] == 0
	})
}

// report builds the report: every kind in the fixed order, its engines by
// name.
func report(want map[finding.Kind]bool, runs []*job, set *finding.Set) Report {
	rep := Report{Findings: set.List()}
	seen := sawAPage(runs)
	for _, ru := range runs {
		if ru.forbidden && ru.stopped == "" && !seen {
			ru.stopped = StopRefused
		}
	}
	for _, k := range finding.Kinds() {
		kr := KindReport{Kind: k, Counts: map[Count]int{}, Engines: []EngineReport{}}
		if !want[k] {
			kr.Status, kr.Reason = StatusSkipped, ReasonNotAsked
			rep.Kinds = append(rep.Kinds, kr)
			continue
		}
		for _, ru := range runs {
			if slices.Contains(ru.target.Kinds, k) {
				er := EngineReport{Name: ru.reg.spec.Name, Status: ru.status, Reason: ru.reason, Counts: map[Count]int{}, Installed: slices.Clone(ru.installed), Stopped: ru.stopped, File: ru.file}
				for c, n := range ru.counts {
					er.Counts[c] = n
					kr.Counts[c] += n
				}
				// Only the web kind asks for pages; the other kinds of the
				// engine got their answers.
				if ru.stopped == StopRefused && k != finding.KindWeb {
					er.Stopped = ""
				}
				if er.Stopped != "" {
					er.Counts[CountCapped]++
					kr.Counts[CountCapped]++
				}
				kr.Installed = append(kr.Installed, ru.installed...)
				kr.NoEnd = append(kr.NoEnd, ru.noEnd...)
				kr.Unsupported = append(kr.Unsupported, ru.unsupported...)
				if kr.Pins == (Pins{}) {
					kr.Pins = ru.pins
				}
				kr.Engines = append(kr.Engines, er)
			}
		}
		slices.Sort(kr.Installed)
		kr.Installed = slices.Compact(kr.Installed)
		kr.Installed = kr.Installed[:min(len(kr.Installed), MaxInstalled):min(len(kr.Installed), MaxInstalled)]
		slices.Sort(kr.Unsupported)
		kr.Unsupported = slices.Compact(kr.Unsupported)
		kr.Unsupported = kr.Unsupported[:min(len(kr.Unsupported), MaxUnsupported):min(len(kr.Unsupported), MaxUnsupported)]
		slices.Sort(kr.NoEnd)
		kr.NoEnd = slices.Compact(kr.NoEnd)
		kr.NoEnd = kr.NoEnd[:min(len(kr.NoEnd), MaxNoEnd):min(len(kr.NoEnd), MaxNoEnd)]
		kr.Status, kr.Reason = worst(kr.Engines)
		// worst takes the reason of the first engine with that status.
		if i := slices.IndexFunc(kr.Engines, func(e EngineReport) bool { return e.Status == kr.Status }); i >= 0 {
			kr.File = kr.Engines[i].File
		}
		rep.Kinds = append(rep.Kinds, kr)
	}
	return rep
}

// worst is the status of a kind from its engines: failed if any failed or
// there is none, else skipped if any was skipped, else ok. The reason is
// that of the first engine, by name, with that status. A status other than
// ok or skipped counts as failed.
func worst(engines []EngineReport) (Status, Reason) {
	if len(engines) == 0 {
		return StatusFailed, ReasonNoEngine
	}
	status, reason := StatusOK, Reason("")
	for _, e := range engines {
		switch e.Status {
		case StatusOK:
		case StatusSkipped:
			if status == StatusOK {
				status, reason = StatusSkipped, e.Reason
			}
		default:
			return StatusFailed, e.Reason
		}
	}
	return status, reason
}

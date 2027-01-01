package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/ratebudget"
)

// stopping is an engine that stops at a limit and keeps what it found. With
// wait it stops when its context is done.
type stopping struct {
	*fake
	stop Stop
	wait bool
}

func (s *stopping) Run(ctx context.Context, _ Target) (Result, error) {
	if s.wait {
		<-ctx.Done()
	}
	return Result{Findings: s.findings, Stopped: s.stop}, nil
}

// An engine that stopped at a limit keeps its findings, says which limit, and
// leaves its kind incomplete. An engine beside it keeps its own state.
func TestAStoppedEngineLeavesItsKindIncomplete(t *testing.T) {
	for _, tt := range []struct {
		name string
		stop Stop
		wait bool
	}{
		{"at a cap", StopTarget, false},
		{"at its timeout", StopTimeout, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &stopping{fake: newFake("a", finding.KindSecret), stop: tt.stop, wait: tt.wait}
			s.findings = []finding.Finding{secretOf(t, "a", "x.env")}
			b := newFake("b", finding.KindSecret)
			opt := only(finding.KindSecret)
			opt.Timeout = 100 * time.Millisecond
			rep := run(t, mustNew(t, 2, s, b), opt)
			kr := kindOf(t, rep, finding.KindSecret)
			if len(rep.Findings) != 1 {
				t.Errorf("findings = %d, want the one found before the stop", len(rep.Findings))
			}
			if !slices.Equal(rep.Incomplete(), []finding.Kind{finding.KindSecret}) {
				t.Errorf("incomplete = %v, want secret", rep.Incomplete())
			}
			if a := kr.Engines[0]; a.Stopped != tt.stop || a.Counts[CountCapped] != 1 {
				t.Errorf("the stopped engine = %+v", a)
			}
			if b := kr.Engines[1]; b.Status != StatusOK || b.Stopped != "" || len(b.Counts) != 0 {
				t.Errorf("the engine beside it = %+v, want ok and nothing left out", b)
			}
		})
	}
}

// An engine that every page refused leaves the web kind incomplete, and not the
// other kinds it checked.
func TestOnlyTheWebKindIsRefusedByPages(t *testing.T) {
	s := &stopping{fake: newFake("a", finding.KindWeb, finding.KindTLS, finding.KindService), stop: StopRefused}
	rep := run(t, mustNew(t, 1, s), only(finding.KindWeb, finding.KindTLS, finding.KindService))
	if !slices.Equal(rep.Incomplete(), []finding.Kind{finding.KindWeb}) {
		t.Errorf("incomplete = %v, want web alone", rep.Incomplete())
	}
	for _, k := range []finding.Kind{finding.KindWeb, finding.KindTLS, finding.KindService} {
		stop, capped := Stop(""), 0
		if k == finding.KindWeb {
			stop, capped = StopRefused, 1
		}
		kr := kindOf(t, rep, k)
		if e := kr.Engines[0]; kr.Status != StatusOK || e.Stopped != stop || e.Counts[CountCapped] != capped || kr.Counts[CountCapped] != capped {
			t.Errorf("%s = %+v, want stopped %q", k, kr, stop)
		}
	}
}

// A kind with a stopped engine and a failed one is failed.
func TestAStoppedEngineDoesNotHideAFailedOne(t *testing.T) {
	s := &stopping{fake: newFake("a", finding.KindSecret), stop: StopTarget}
	b := newFake("b", finding.KindSecret)
	b.err = errors.New("broke")
	if kr := kindOf(t, run(t, mustNew(t, 2, s, b), only(finding.KindSecret)), finding.KindSecret); kr.Status != StatusFailed {
		t.Errorf("secret = %s, want failed", kr.Status)
	}
}

// A stop that is not in the list fails the engine: it could carry text from a
// scan.
func TestAnUnknownStopFailsTheEngine(t *testing.T) {
	s := &stopping{fake: newFake("a", finding.KindSecret), stop: "hunter2"}
	kr := kindOf(t, run(t, mustNew(t, 1, s), only(finding.KindSecret)), finding.KindSecret)
	if kr.Status != StatusFailed || kr.Engines[0].Stopped != "" {
		t.Errorf("secret = %+v, want failed with no stop", kr)
	}
}

func TestStopOfNamesTheLimit(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want Stop
	}{
		{nil, ""},
		{ratebudget.ErrTargetBudget, StopTarget},
		{ratebudget.ErrRunBudget, StopRun},
		{fmt.Errorf("wrapped: %w", ratebudget.ErrRunDeadline), StopDeadline},
		{context.DeadlineExceeded, StopTimeout},
		{context.Canceled, StopCanceled},
		{ratebudget.ErrNoBudget, StopBudget},
	} {
		if got := StopOf(tt.err); got != tt.want {
			t.Errorf("StopOf(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

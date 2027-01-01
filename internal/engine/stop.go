package engine

import (
	"context"
	"errors"

	"github.com/sgnd/cops/internal/ratebudget"
)

// Stop names the limit at which an engine stopped before its checks were
// done. It is always one of the fixed texts below, never text from an engine.
type Stop string

// The limits. An engine that did all its checks has the empty Stop.
const (
	StopTarget   Stop = "the limit on requests to one host"
	StopRun      Stop = "the limit on requests of one run"
	StopDeadline Stop = "the time limit of one run"
	StopTimeout  Stop = "the timeout of the engine"
	StopCanceled Stop = "the run was canceled"
	StopBudget   Stop = "the request budget refused a request"

	// StopRefused is no limit: the engine asked for every page, and each one
	// that answered was a refusal (reply.Refused), so nothing was
	// tested. It holds for the web kind alone, also in an engine with more.
	StopRefused Stop = "every page that answered was a refusal or an error"
)

var stops = []Stop{StopTarget, StopRun, StopDeadline, StopTimeout, StopCanceled, StopBudget, StopRefused}

// StopOf is the Stop for the error of a request budget or of a context. It is
// empty for nil. An error it does not know is StopBudget, never empty: the
// request was not sent, so the checks were not done.
func StopOf(err error) Stop {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ratebudget.ErrTargetBudget):
		return StopTarget
	case errors.Is(err, ratebudget.ErrRunBudget):
		return StopRun
	case errors.Is(err, ratebudget.ErrRunDeadline):
		return StopDeadline
	case errors.Is(err, context.DeadlineExceeded):
		return StopTimeout
	case errors.Is(err, context.Canceled):
		return StopCanceled
	}
	return StopBudget
}

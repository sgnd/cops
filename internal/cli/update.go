package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/advisory"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
)

// updateData is advisory.Update; a test sets another.
var updateData = advisory.Update

// updateFlags are the flags of update.
type updateFlags struct {
	set     *flag.FlagSet
	data    bool
	timeout time.Duration
}

func newUpdateFlags() *updateFlags {
	f := &updateFlags{set: flag.NewFlagSet("update", flag.ContinueOnError)}
	f.set.SetOutput(io.Discard) // its messages repeat what was typed
	f.set.BoolVar(&f.data, "data", false, "fetch the public advisory data that packages are looked up in")
	f.set.DurationVar(&f.timeout, "timeout", time.Hour, "stop after this `DURATION`, such as 30m")
	return f
}

// newerVersionHint says how to get a newer cops until update does it. It is
// fixed text: cops does not look up which version is the newest. COPS_VERSION
// stands before sh, as in front of curl the script would not see it.
const newerVersionHint = "for a newer cops on Linux or macOS, run the install line again: " +
	"curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | sh " +
	"(it installs the newest full release, or the newest release candidate while there is no full release; " +
	"for a version you choose, end the line with | COPS_VERSION=vX.Y.Z sh, or vX.Y.Z-rc.N for a candidate). " +
	"On Windows, download cops_windows_amd64.zip from https://github.com/sgnd/cops/releases. " +
	"For newer advisory data, run cops update --data"

// runUpdate fetches the advisory data with --data. An agent may do that: it
// fetches data from fixed addresses and no code. cops itself is not updated
// by it yet, and that will need a person.
func runUpdate(c call) (Result, *out.Error) {
	f := newUpdateFlags()
	if err := f.set.Parse(c.rest); err != nil {
		return Result{}, flagError(f.set, len(c.rest), err)
	}
	if f.set.NArg() > 0 {
		return Result{}, out.Usage("update takes only flags: --data and --timeout")
	}
	if f.timeout <= 0 {
		return Result{}, out.Usage("--timeout is not above zero")
	}
	if !f.data {
		return Result{}, out.Errf(out.ExitError, "COMING_SOON", newerVersionHint, "update of cops itself is coming soon")
	}
	dir, err := home.Dir()
	if err != nil {
		return Result{}, homeErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.timeout)
	defer cancel()
	files, err := updateData(ctx, advisory.Dir(dir), c.say)
	if files == nil && err != nil {
		return Result{}, homeErr(err)
	}
	var b strings.Builder
	for _, f := range files {
		if f.Error != "" {
			fmt.Fprintf(&b, "%s: not updated: %s\n", f.Name, f.Error)
		} else {
			fmt.Fprintf(&b, "%s: %d\n", f.Name, f.Entries)
		}
	}
	if err != nil {
		return Result{}, out.Errf(out.ExitError, "DATA", "a file that was not updated is as it was before; run it again later", "%v: %s", err, strings.TrimSpace(strings.ReplaceAll(b.String(), "\n", "; ")))
	}
	b.WriteString("The data is OSV's (osv.dev, each source under its own licence), CISA's and FIRST's (first.org/epss).\n")
	return Result{Data: map[string]any{"files": files}, Text: b.String()}, nil
}

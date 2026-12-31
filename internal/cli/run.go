package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/out"
)

// Env is what Run needs from the process around it.
type Env struct {
	Stdout, Stderr io.Writer
	// Version and Commit are stamped into a release build; a build without
	// them has Version "dev" and no commit.
	Version string
	Commit  string
	// Agent: print one JSON envelope on stdout. Otherwise print text for a
	// person.
	Agent bool
	// Confirm asks the person at the terminal to type host, and says
	// whether they did. Nil means there is no person to ask.
	Confirm func(host, question string) bool
}

// router is the command tree, the tier of each command and the code behind
// it. Run uses the table's; a test can build its own.
type router struct {
	tree     *node
	tierOf   func(Key) (Tier, bool)
	handlers map[Key]handler
}

var tableRouter = router{tree: root, tierOf: TierOf, handlers: handlers}

// Run routes args to a command, prints its result and returns the exit code.
func Run(args []string, env Env) int { return tableRouter.run(args, env) }

func (r router) run(args []string, env Env) int {
	start := time.Now()
	// "cops help WORDS" is a plain synonym of "cops --help WORDS".
	if len(args) > 0 && args[0] == "help" {
		args = append([]string{"--help"}, args[1:]...)
	}
	if len(args) == 1 && args[0] == "--version" {
		res, verr := runVersion(call{version: env.Version, commit: env.Commit})
		return emit(env, "version", res, verr, start)
	}
	if len(args) == 0 || isHelp(args) {
		command, res, herr := r.help(args)
		return emit(env, command, res, herr, start)
	}
	leaf, rest, words, rerr := r.resolve(args)
	if rerr != nil {
		return emit(env, strings.Join(words, " "), Result{}, rerr, start)
	}
	tier, ok := r.tierOf(leaf.Key)
	if !ok {
		return emit(env, leaf.Command(), Result{}, noTier(leaf), start)
	}
	h, ok := r.handlers[leaf.Key]
	switch {
	case !ok:
		h = comingSoon
	case tier > TierChange && !asksItself[leaf.Key]:
		return emit(env, leaf.Command(), Result{}, out.NeedsPerson("%s needs a person, and cannot ask for one yet", leaf.Command()), start)
	}
	res, herr := h(call{leaf: leaf, rest: rest, version: env.Version, commit: env.Commit, agent: env.Agent, confirm: env.Confirm,
		say: func(s string) { fmt.Fprintln(env.Stderr, s) }, built: r.built})
	return emit(env, leaf.Command(), res, herr, start)
}

// noTier stops a leaf that has no tier row: without one cops cannot tell
// what an agent may do with it, so it does not run.
func noTier(l Leaf) *out.Error {
	return out.Errf(out.ExitPolicy, "POLICY",
		"this is a bug in cops: the command has no safety tier; report it, no flag lifts this stop",
		"%s has no safety tier, so it does not run", l.Command())
}

func emit(env Env, command string, res Result, err *out.Error, start time.Time) int {
	if env.Agent {
		e := out.Envelope{
			OK: err == nil, Command: command, Data: res.Data, Error: err,
			Meta: out.Meta{Version: env.Version, DurationMS: time.Since(start).Milliseconds()},
		}
		if werr := out.Write(env.Stdout, e, false); werr != nil {
			fmt.Fprintf(env.Stderr, "cops: writing the result: %v\n", werr)
			return out.ExitError
		}
	} else if err != nil {
		hint := err.Hint
		if hint == "" {
			hint = out.DefaultHint(err.Exit)
		}
		fmt.Fprintf(env.Stderr, "cops: %s: %s\nhint: %s\n", err.Code, err.Message, hint)
	} else {
		fmt.Fprint(env.Stdout, res.Text)
	}
	if err != nil {
		return err.Exit
	}
	return res.Exit
}

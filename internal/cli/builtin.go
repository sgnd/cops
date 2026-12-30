package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sgnd/cops/internal/out"
)

// Result is what a command that ran returns: Data for the envelope, Text for
// a person. Exit is the exit code of a command that ran and says no, such
// as a failed gate; it is zero for everything else.
type Result struct {
	Data any
	Text string
	Exit int
}

type call struct {
	leaf    Leaf
	rest    []string
	version string
	commit  string
	agent   bool
	confirm func(host, question string) bool
	say     func(string) // a line for who waits, on stderr
	built   func(Leaf) bool
}

type handler func(c call) (Result, *out.Error)

// handlers are the commands that are built. Every other leaf answers
// COMING_SOON until its row lands.
var handlers = map[Key]handler{
	{Verb: "version"}: runVersion,
	{Verb: "schema"}:  runSchema,
	{Verb: "update"}:  runUpdate,

	{Scope: TeamBlue, Verb: "check"}: runBlueCheck,
	{Scope: TeamRed, Verb: "check"}:  runRedCheck,

	{Scope: "grant", Verb: "add"}:    runRedGrantAdd,
	{Scope: "grant", Verb: "list"}:   runRedGrantList,
	{Scope: "grant", Verb: "remove"}: runRedGrantRemove,

	{Scope: "domain", Verb: "discover"}: runRedDiscover,
}

// asksItself are the built commands above change tier whose own code stops
// for a person, or does nothing yet that needs one. The router runs no other built command above change tier.
var asksItself = map[Key]bool{
	{Scope: TeamRed, Verb: "check"}: true, // runs without asking on this machine only
	{Verb: "update"}:                true, // fetches data only; see runUpdate

	// Writing or removing a saved permission is safety tier or stricter; the
	// handler lets only a person do it, and refuses an agent itself.
	{Scope: "grant", Verb: "add"}:    true,
	{Scope: "grant", Verb: "remove"}: true,

	// Discovery reaches a target; the handler runs without asking on this
	// machine or inside a saved permission, and refuses an agent otherwise.
	{Scope: "domain", Verb: "discover"}: true,
}

// personOnly are the built commands that no agent may run, whatever is saved,
// and what the refusal says. The handlers refuse by it (refuseAgent), and help
// marks the commands by it.
var personOnly = map[Key]string{
	{Scope: "grant", Verb: "add"}:    "saving a permission to test a target is a person's decision; an agent cannot do it. Run this at a terminal",
	{Scope: "grant", Verb: "remove"}: "removing a permission is a person's decision; an agent cannot do it. Run this at a terminal",
}

// refuseAgent stops the command k of personOnly when no person is there to
// ask, and returns nil when one is. It refuses a command without a row too.
func refuseAgent(c call, k Key) *out.Error {
	if !c.agent && c.confirm != nil {
		return nil
	}
	return out.NeedsPerson("%s", personOnly[k])
}

func comingSoon(c call) (Result, *out.Error) {
	return Result{}, out.Errf(out.ExitError, "COMING_SOON",
		"the command exists and is coming soon",
		"%s is coming soon", c.leaf.Command())
}

// devVersion is the version of a build that had none stamped in.
const devVersion = "dev"

func runVersion(c call) (Result, *out.Error) {
	if len(trimDashDash(c.rest)) > 0 {
		return Result{}, out.Usage("version takes no word or flag after it")
	}
	text := "cops " + c.version
	switch {
	case c.version == devVersion:
		text += ": a development build, not a release"
	case c.commit != "":
		text += ", commit " + c.commit
	}
	return Result{Data: map[string]string{"version": c.version, "commit": c.commit}, Text: text + "\n"}, nil
}

type schemaCommand struct {
	Command string `json:"command"`
	Scope   string `json:"scope,omitempty"`
	Area    string `json:"area,omitempty"`
	Verb    string `json:"verb"`
	Tier    string `json:"tier"`
	Built   bool   `json:"built"`
}

// schemaFlags are the flags of schema.
type schemaFlags struct {
	set        *flag.FlagSet
	comingSoon bool
}

func newSchemaFlags() *schemaFlags {
	f := &schemaFlags{set: flag.NewFlagSet("schema", flag.ContinueOnError)}
	f.set.SetOutput(io.Discard) // its messages repeat what was typed
	f.set.BoolVar(&f.comingSoon, "coming-soon", false, "list the commands that are coming soon as well")
	return f
}

// runSchema lists the built commands with their tier, and with --coming-soon
// every command of the table.
func runSchema(c call) (Result, *out.Error) {
	f := newSchemaFlags()
	if err := f.set.Parse(c.rest); err != nil {
		return Result{}, flagError(f.set, len(c.rest), err)
	}
	if f.set.NArg() > 0 {
		return Result{}, out.Usage("schema takes only a flag: --coming-soon")
	}
	cmds := []schemaCommand{}
	var text strings.Builder
	for _, l := range Leaves() {
		built := c.built(l)
		if !built && !f.comingSoon {
			continue
		}
		tier := tierName(l.Key)
		cmds = append(cmds, schemaCommand{l.Command(), l.Key.Scope, l.Key.Area, l.Key.Verb, tier, built})
		mark := ""
		if !built {
			mark = "  (coming soon)"
		}
		fmt.Fprintf(&text, "%-10s %s%s\n", tier, l.Command(), mark)
	}
	return Result{Data: map[string]any{"commands": cmds}, Text: text.String()}, nil
}

package cli

import (
	"fmt"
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
	agent   bool
	confirm func(host, question string) bool
	say     func(string) // a line for who waits, on stderr
}

type handler func(c call) (Result, *out.Error)

// handlers are the commands that are built. Every other leaf answers
// NOT_BUILT until its row lands.
var handlers = map[Key]handler{
	{Verb: "version"}: runVersion,
	{Verb: "schema"}:  runSchema,
	{Verb: "update"}:  runUpdate,

	{Scope: TeamBlue, Verb: "check"}: runBlueCheck,
	{Scope: TeamRed, Verb: "check"}:  runRedCheck,
}

// asksItself are the built commands above change tier whose own code stops
// for a person, or does nothing yet that needs one. The router runs no other built command above change tier.
var asksItself = map[Key]bool{
	{Scope: TeamRed, Verb: "check"}: true, // runs without asking on this machine only
	{Verb: "update"}:                true, // fetches data only; see runUpdate
}

func notBuilt(c call) (Result, *out.Error) {
	return Result{}, out.Errf(out.ExitError, "NOT_BUILT",
		"the command exists but is not built yet",
		"%s is not built yet", c.leaf.Command())
}

func runVersion(c call) (Result, *out.Error) {
	return Result{Data: map[string]string{"version": c.version}, Text: "cops " + c.version + "\n"}, nil
}

type schemaCommand struct {
	Command string `json:"command"`
	Scope   string `json:"scope,omitempty"`
	Area    string `json:"area,omitempty"`
	Verb    string `json:"verb"`
	Tier    string `json:"tier"`
}

func runSchema(call) (Result, *out.Error) {
	var cmds []schemaCommand
	var text strings.Builder
	for _, l := range Leaves() {
		tier := tierName(l.Key)
		cmds = append(cmds, schemaCommand{l.Command(), l.Key.Scope, l.Key.Area, l.Key.Verb, tier})
		fmt.Fprintf(&text, "%-10s %s\n", tier, l.Command())
	}
	return Result{Data: map[string]any{"commands": cmds}, Text: text.String()}, nil
}

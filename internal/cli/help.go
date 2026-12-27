package cli

import (
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/out"
)

// isHelp reports whether args ask for help: --help or -h as a flag of its
// own. After "--" every word belongs to the command. Until flags are in the
// table, the word after a flag without "=" may be that flag's value, so it
// is not read as help.
func isHelp(args []string) bool {
	afterFlag := false
	for _, a := range args {
		switch {
		case a == "--":
			return false
		case afterFlag:
			afterFlag = false
		case a == "--help" || a == "-h":
			return true
		case strings.HasPrefix(a, "-") && !strings.Contains(a, "="):
			afterFlag = true
		}
	}
	return false
}

// helpData is what help says, for an agent's envelope. Built is false for
// a command, or a group of commands, that answers COMING_SOON: help then lists
// nothing under it.
type helpData struct {
	Usage    string     `json:"usage"`
	Tier     string     `json:"tier,omitempty"`
	Built    bool       `json:"built"`
	Commands []string   `json:"commands,omitempty"`
	Flags    []helpFlag `json:"flags,omitempty"`
}

// helpFlag is one flag of a built command. Value names what the flag takes,
// empty for a flag that takes nothing.
type helpFlag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Usage string `json:"usage"`
}

// name is the flag as help prints it: with its value, if it takes one.
func (f helpFlag) name() string {
	return strings.TrimSpace(f.Name + " " + f.Value)
}

// help says what comes next at the level the words reach. It is the only
// help there is: no help command, no help topics. A word that is not in the
// table is the same usage error it is without --help. command is the
// table's words that were reached. Only what leads to a built command is
// listed.
func (r router) help(args []string) (command string, res Result, err *out.Error) {
	var words []string
	for _, a := range args {
		if a != "--help" && a != "-h" {
			words = append(words, a)
		}
	}
	at, used, path := r.tree.descend(words)
	command = strings.Join(path, " ")
	if at.leaf == nil && used < len(words) && !strings.HasPrefix(words[used], "-") {
		return command, Result{}, r.stopped(at, words[used:], path)
	}
	prefix := strings.TrimSpace("cops " + command)
	d := helpData{Built: r.shows(at)}
	if at.leaf != nil {
		tier, _ := r.tierOf(at.leaf.Key)
		d.Usage, d.Tier = prefix+" [NAME] [flags]", tier.String()
		if u, ok := usages[at.leaf.Key]; ok && d.Built {
			d.Usage, d.Flags = u.line(prefix), u.list()
		}
	} else {
		d.Usage, d.Commands = prefix+" <command>", r.shown(at)
	}
	return command, Result{Data: d, Text: d.text(command == "")}, nil
}

func (d helpData) text(top bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n", d.Usage)
	if d.Tier != "" {
		fmt.Fprintf(&b, "tier: %s\n", d.Tier)
	}
	if !d.Built {
		b.WriteString("coming soon\n")
		return b.String()
	}
	if len(d.Commands) > 0 {
		fmt.Fprintf(&b, "\ncommands:\n  %s\n", strings.Join(d.Commands, "\n  "))
	}
	if len(d.Flags) > 0 {
		b.WriteString("\nflags:\n")
		width := 0
		for _, f := range d.Flags {
			width = max(width, len(f.name()))
		}
		for _, f := range d.Flags {
			fmt.Fprintf(&b, "  %-*s  %s\n", width, f.name(), f.Usage)
		}
	}
	if top {
		b.WriteString("\nCommands that are coming soon are left out; cops schema --coming-soon lists them.\n")
	}
	return b.String()
}

// built says whether code stands behind the leaf. Every other leaf answers
// COMING_SOON.
func (r router) built(l Leaf) bool {
	_, ok := r.handlers[l.Key]
	return ok
}

// shows says whether a built command is at n or under it.
func (r router) shows(n *node) bool {
	if n.leaf != nil {
		return r.built(*n.leaf)
	}
	return slices.ContainsFunc(n.order, func(w string) bool { return r.shows(n.kids[w]) })
}

// shown returns the words after n that lead to a built command, in table
// order.
func (r router) shown(n *node) []string {
	var ws []string
	for _, w := range n.order {
		if r.shows(n.kids[w]) {
			ws = append(ws, w)
		}
	}
	return ws
}

// usage says how a built command is called: the word it takes after its
// name, and its flags. The flags come from the set the command parses, so
// help and the command cannot differ.
type usage struct {
	arg   string               // such as "[FOLDER]" or "HOST"; empty when it takes none
	flags func() *flag.FlagSet // nil when it takes no flag
}

// usages has a row for every built command; a test fails for one without.
var usages = map[Key]usage{
	{Verb: "version"}:                {},
	{Verb: "schema"}:                 {flags: func() *flag.FlagSet { return newSchemaFlags().set }},
	{Verb: "update"}:                 {flags: func() *flag.FlagSet { return newUpdateFlags().set }},
	{Scope: TeamBlue, Verb: "check"}: {"[FOLDER]", func() *flag.FlagSet { return newBlueFlags().set }},
	{Scope: TeamRed, Verb: "check"}:  {"HOST", func() *flag.FlagSet { return newCheckFlags().set }},

	{Scope: "grant", Verb: "add"}:    {"HOST", func() *flag.FlagSet { return newGrantAddFlags().set }},
	{Scope: "grant", Verb: "list"}:   {},
	{Scope: "grant", Verb: "remove"}: {arg: "HOST"},

	{Scope: "domain", Verb: "discover"}: {"HOST", func() *flag.FlagSet { return newCheckFlags().set }},
}

func (u usage) line(prefix string) string {
	s := prefix
	if u.arg != "" {
		s += " " + u.arg
	}
	if u.flags != nil {
		s += " [flags]"
	}
	return s
}

// list returns the flags in the order of their names. A default that is
// not empty or false is named.
func (u usage) list() []helpFlag {
	if u.flags == nil {
		return nil
	}
	var fs []helpFlag
	u.flags().VisitAll(func(f *flag.Flag) {
		value, text := flag.UnquoteUsage(f)
		if f.DefValue != "" && f.DefValue != "false" {
			text += " (default " + f.DefValue + ")"
		}
		fs = append(fs, helpFlag{Name: "--" + f.Name, Value: value, Usage: text})
	})
	return fs
}

func tierName(k Key) string {
	t, _ := TierOf(k)
	return t.String()
}

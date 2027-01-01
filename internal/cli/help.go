package cli

import (
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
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
// nothing under it. Commands are the next words; About has a line for every
// built command under them. Tiers is there at the top only.
type helpData struct {
	Usage     string        `json:"usage"`
	Tier      string        `json:"tier,omitempty"`
	TierMeans string        `json:"tier_means,omitempty"`
	Person    bool          `json:"person_only,omitempty"` // an agent is refused (personOnly)
	Built     bool          `json:"built"`
	Commands  []string      `json:"commands,omitempty"`
	About     []helpCommand `json:"about,omitempty"`
	Tiers     []helpTier    `json:"tiers,omitempty"`
	Flags     []helpFlag    `json:"flags,omitempty"`
}

// helpCommand is the line of one built command. Kinds are those its --only
// and --skip take.
type helpCommand struct {
	Command string         `json:"command"`
	Arg     string         `json:"arg,omitempty"`
	About   string         `json:"about"`
	Kinds   []finding.Kind `json:"kinds,omitempty"`
	Person  bool           `json:"person_only,omitempty"` // an agent is refused (personOnly)
}

// name is the command as help prints it: with the word it takes.
func (c helpCommand) name() string {
	return strings.TrimSpace(c.Command + " " + c.Arg)
}

// helpTier says what a tier means.
type helpTier struct {
	Name  string `json:"name"`
	Means string `json:"means"`
}

// tierMeans says what each tier means; a test fails for a tier without.
var tierMeans = map[Tier]string{
	TierRead:      "only looks",
	TierChange:    "can be undone, or touches only what is cops's own",
	TierProtected: "a change on a protected target; no command has it yet",
	TierDangerous: "cannot be undone, or removes what others use",
	TierSafety:    "can change how cops checks, or what it may reach",
	TierPerson:    "needs a person's yes, at the terminal or saved before; a check of this machine does not",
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
// help there is: run turns the word help in front into --help, and there are
// no help topics. A word that is not in the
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
		d.Usage, d.Tier, d.TierMeans = prefix+" [NAME] [flags]", tier.String(), tierMeans[tier]
		if u, ok := usages[at.leaf.Key]; ok && d.Built {
			d.Usage, d.Flags = u.line(prefix), u.list()
			_, d.Person = personOnly[at.leaf.Key]
		}
	} else {
		d.Usage, d.Commands, d.About = prefix+" <command>", r.shown(at), r.about(at)
		if command == "" {
			for t := TierRead; t <= TierPerson; t++ {
				d.Tiers = append(d.Tiers, helpTier{t.String(), tierMeans[t]})
			}
		}
	}
	return command, Result{Data: d, Text: d.text(command == "")}, nil
}

func (d helpData) text(top bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n", d.Usage)
	if d.Tier != "" {
		fmt.Fprintf(&b, "tier: %s (%s)\n", d.Tier, d.TierMeans)
	}
	if d.Person {
		b.WriteString("needs a person at the terminal; an agent is refused\n")
	}
	if !d.Built {
		b.WriteString("coming soon\n")
		return b.String()
	}
	var commands, kinds, tiers, flags [][2]string
	for _, c := range d.About {
		about := c.About
		if c.Person {
			about += " (needs a person at the terminal)"
		}
		commands = append(commands, [2]string{c.name(), about})
		if len(c.Kinds) > 0 {
			kinds = append(kinds, [2]string{c.Command, join(c.Kinds)})
		}
	}
	for _, t := range d.Tiers {
		tiers = append(tiers, [2]string{t.Name, t.Means})
	}
	for _, f := range d.Flags {
		flags = append(flags, [2]string{f.name(), f.Usage})
	}
	block(&b, "commands", commands)
	block(&b, "kinds that --only and --skip take", kinds)
	block(&b, "tiers, which cops schema gives for each command", tiers)
	block(&b, "flags", flags)
	if top {
		b.WriteString("\nCommands that are coming soon are left out; cops schema --coming-soon lists them.\n" +
			"This text is for a terminal. In a pipe or a file, or with COPS_AGENT=1, every answer is one line of JSON.\n")
	}
	return b.String()
}

// block writes a heading and its rows, the second column lined up. It writes
// nothing for no rows.
func block(b *strings.Builder, heading string, rows [][2]string) {
	if len(rows) == 0 {
		return
	}
	width := 0
	for _, r := range rows {
		width = max(width, len(r[0]))
	}
	fmt.Fprintf(b, "\n%s:\n", heading)
	for _, r := range rows {
		fmt.Fprintf(b, "  %-*s  %s\n", width, r[0], r[1])
	}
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

// about returns the line of every built command at n or under it, in table
// order.
func (r router) about(n *node) []helpCommand {
	if n.leaf != nil {
		if !r.built(*n.leaf) {
			return nil
		}
		u := usages[n.leaf.Key]
		_, person := personOnly[n.leaf.Key]
		return []helpCommand{{n.leaf.Command(), u.arg, u.about, u.kinds, person}}
	}
	var cs []helpCommand
	for _, w := range n.order {
		cs = append(cs, r.about(n.kids[w])...)
	}
	return cs
}

// usage says what a built command does and how it is called: the word it
// takes after its name, the kinds it checks, and its flags. The flags come
// from the set the command parses, so help and the command cannot differ.
type usage struct {
	about string               // one line
	arg   string               // such as "[FOLDER]" or "HOST"; empty when it takes none
	kinds []finding.Kind       // what --only and --skip take; nil when it has neither
	flags func() *flag.FlagSet // nil when it takes no flag
}

// usages has a row for every built command; a test fails for one without.
var usages = map[Key]usage{
	{Verb: "version"}: {about: "print the version and the commit it was built from"},
	{Verb: "schema"}: {about: "list the commands that work, each with its tier",
		flags: func() *flag.FlagSet { return newSchemaFlags().set }},
	{Verb: "update"}: {about: "with --data, fetch the public advisory data that packages are looked up in",
		flags: func() *flag.FlagSet { return newUpdateFlags().set }},
	{Scope: TeamBlue, Verb: "check"}: {about: "check a folder, this one by default, for secrets, vulnerable packages and unsafe settings",
		arg: "[FOLDER]", kinds: blueKinds, flags: func() *flag.FlagSet { return newBlueFlags().set }},
	{Scope: TeamRed, Verb: "check"}: {about: "look at a host from the outside: open services, web headers and TLS",
		arg: "HOST", kinds: redKinds, flags: func() *flag.FlagSet { return newRedFlags().set }},

	{Scope: "grant", Verb: "add"}: {about: "save a permission to test a host",
		arg: "HOST", flags: func() *flag.FlagSet { return newGrantAddFlags().set }},
	{Scope: "grant", Verb: "list"}: {about: "list the saved permissions"},
	{Scope: "grant", Verb: "remove"}: {about: "delete the saved permission for a host",
		arg: "HOST", flags: func() *flag.FlagSet { return newGrantRemoveFlags().set }},

	{Scope: "domain", Verb: "discover"}: {about: "map the hosts a domain exposes",
		arg: "HOST", kinds: discoverKinds, flags: func() *flag.FlagSet { return newCheckFlags(discoverKinds).set }},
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

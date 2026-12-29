// Package cli is the command table of cops: every command that exists, the
// tier of each, and the routing from the words a caller types to the code
// behind them.
//
// The table is data. A command is added by adding a row here and a tier in
// tiers.go; a test fails when either is missing.
package cli

import "strings"

// Key is what protections are keyed by: the noun (or type) and the verb,
// plus the area inside a type or noun when there is one. It never holds the
// full path, so a new provider or kind needs no new tier row.
type Key struct {
	Scope string // type, noun or team; empty for a built-in
	Area  string // area inside a type or noun, empty if none
	Verb  string
}

// Leaf is one command a caller can run.
type Leaf struct {
	Path []string // the words as typed, before NAME and flags
	Key  Key
}

// Command is the path as one string: "blue project git hook install".
func (l Leaf) Command() string { return strings.Join(l.Path, " ") }

// builtins are the verbs that stand alone at the top, or span nouns.
var builtins = []string{
	"list", "test", "update", "version", "schema",
	"export", "import", "status", "doctor",
}

// The two teams. Every type belongs to one of them, and the team is the
// first word of its commands.
//
// Blue looks from the inside at what you have: it reads files and settings
// and touches no one else's system. Red looks from the outside at a running
// target, as an attacker would: it sends requests, so it needs permission
// for that target.
const (
	TeamBlue = "blue"
	TeamRed  = "red"
)

var teams = []string{TeamBlue, TeamRed}

// redGrantVerbs are the red team's saved-permission commands. A grant sits
// under the team, not under a type, because the permission governs every
// active red step that reaches a target, not one kind of target.
var redGrantVerbs = []string{"add", "list", "remove"}

// providerVerbs are the verbs every provider has.
var providerVerbs = []string{"add", "edit", "list", "remove", "rename", "show", "test", "check"}

type area struct {
	provider string
	name     string
	verbs    []string
}

type typeDef struct {
	team      string
	name      string
	providers []string
	areas     []area
}

// types are the things cops looks at, by team.
var types = []typeDef{
	{TeamBlue, "project", []string{"git", "folder"}, []area{{"git", "hook", []string{"install", "uninstall", "list"}}}},
	{TeamBlue, "image", []string{"oci", "docker"}, []area{{"oci", "signature", []string{"check"}}}},
	{TeamBlue, "cloud", []string{"aws", "gcp", "azure", "cloudflare"}, nil},
	{TeamBlue, "cluster", []string{"kubernetes"}, nil},
	{TeamRed, "site", []string{"http"}, nil},
}

type nounArea struct {
	name  string
	verbs []string
}

type nounDef struct {
	name  string
	kinds []string // a noun with kinds also has a bare `NOUN list` for every kind
	verbs []string
	areas []nounArea
}

// nouns are cops's own things.
var nouns = []nounDef{
	{name: "credential", kinds: []string{"password", "token", "access-key"}, verbs: []string{"add", "edit", "list", "remove", "rename", "show"}},
	{name: "group", verbs: []string{"create", "edit", "list", "show", "rename", "remove"}},
	{name: "policy", verbs: []string{"check", "create", "edit", "list", "show", "remove"}},
	{name: "engine", verbs: []string{"list", "show", "test"}},
	{name: "finding", verbs: []string{"list", "show", "add"}},
	{name: "waiver", kinds: []string{"finding", "baseline", "path"}, verbs: []string{"create", "edit", "list", "show", "remove"}},
	{name: "report", kinds: []string{"findings", "sbom"}, verbs: []string{"create", "list", "show", "remove"}},
	{name: "config", verbs: []string{"get", "set", "show"}},
	{name: "audit", verbs: []string{"list", "check", "export"}},
	{name: "agent", areas: []nounArea{{"skill", []string{"install", "uninstall"}}, {"mcp", []string{"start", "stop"}}}},
}

// Leaves returns every command in the table, in table order.
func Leaves() []Leaf {
	var ls []Leaf
	for _, v := range builtins {
		ls = append(ls, Leaf{[]string{v}, Key{Verb: v}})
	}
	for _, team := range teams {
		ls = append(ls, Leaf{[]string{team, "check"}, Key{Scope: team, Verb: "check"}})
		if team == TeamRed {
			for _, v := range redGrantVerbs {
				ls = append(ls, Leaf{[]string{team, "grant", v}, Key{Scope: "grant", Verb: v}})
			}
			ls = append(ls, Leaf{[]string{team, "domain", "discover"}, Key{Scope: "domain", Verb: "discover"}})
		}
		for _, t := range types {
			if t.team == team {
				ls = append(ls, typeLeaves(t)...)
			}
		}
	}
	for _, n := range nouns {
		if len(n.kinds) > 0 {
			ls = append(ls, Leaf{[]string{n.name, "list"}, Key{Scope: n.name, Verb: "list"}})
		}
		for _, k := range orNone(n.kinds) {
			for _, v := range n.verbs {
				ls = append(ls, Leaf{withKind(n.name, k, v), Key{Scope: n.name, Verb: v}})
			}
		}
		for _, a := range n.areas {
			for _, v := range a.verbs {
				ls = append(ls, Leaf{[]string{n.name, a.name, v}, Key{Scope: n.name, Area: a.name, Verb: v}})
			}
		}
	}
	return ls
}

// typeLeaves returns the commands of one type: every provider's verbs, then
// its areas.
func typeLeaves(t typeDef) []Leaf {
	var ls []Leaf
	for _, p := range t.providers {
		for _, v := range providerVerbs {
			ls = append(ls, Leaf{[]string{t.team, t.name, p, v}, Key{Scope: t.name, Verb: v}})
		}
	}
	for _, a := range t.areas {
		for _, v := range a.verbs {
			ls = append(ls, Leaf{[]string{t.team, t.name, a.provider, a.name, v}, Key{Scope: t.name, Area: a.name, Verb: v}})
		}
	}
	return ls
}

// orNone makes a noun without kinds loop once, with no kind word.
func orNone(kinds []string) []string {
	if len(kinds) == 0 {
		return []string{""}
	}
	return kinds
}

func withKind(noun, kind, verb string) []string {
	if kind == "" {
		return []string{noun, verb}
	}
	return []string{noun, kind, verb}
}

// TopLevel returns the first word of every command: the closed top level.
func TopLevel() []string {
	var names []string
	seen := map[string]bool{}
	for _, l := range Leaves() {
		if !seen[l.Path[0]] {
			seen[l.Path[0]] = true
			names = append(names, l.Path[0])
		}
	}
	return names
}

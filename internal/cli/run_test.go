package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/out"
)

type result struct {
	code   int
	stdout string
	stderr string
}

func run(t *testing.T, agent bool, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, Env{Stdout: &out, Stderr: &errOut, Version: "9.9.9", Agent: agent})
	return result{code, out.String(), errOut.String()}
}

type envelope struct {
	OK      bool            `json:"ok"`
	Command string          `json:"command"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	} `json:"error"`
	Meta struct {
		Contract int    `json:"contract"`
		Version  string `json:"version"`
	} `json:"meta"`
}

func decode(t *testing.T, s string) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		t.Fatalf("stdout is not one JSON envelope: %v: %q", err, s)
	}
	return e
}

// --version is plain text for a person and one envelope for an agent.
func TestRunVersionFlag(t *testing.T) {
	r := run(t, false, "--version")
	if r.code != 0 || r.stdout != "cops 9.9.9\n" || r.stderr != "" {
		t.Errorf("person: got %+v", r)
	}
	r = run(t, true, "--version")
	e := decode(t, r.stdout)
	var d struct{ Version string }
	if err := json.Unmarshal(e.Data, &d); err != nil || r.code != 0 || !e.OK || e.Command != "version" || d.Version != "9.9.9" {
		t.Errorf("agent: got %+v envelope %+v data %s", r, e, e.Data)
	}
}

// The word help in front gives the same answer as --help, for a person and
// for an agent, also for a command that is coming soon and for a word that is
// not in the table, which is not repeated.
func TestHelpWordIsTheHelpFlag(t *testing.T) {
	const typed = "hunter2hunter2"
	for _, words := range [][]string{nil, {"blue"}, {"blue", "check"}, {"blue", "scan"}, {"version"}, {"credential", "token", "add"}, {typed}, {"blue", typed}} {
		withWord := append([]string{"help"}, words...)
		withFlag := append(slices.Clone(words), "--help")
		if got, want := run(t, false, withWord...), run(t, false, withFlag...); got != want {
			t.Errorf("%v: got %+v, want %+v as for %v", withWord, got, want, withFlag)
		}
		r, want := run(t, true, withWord...), run(t, true, withFlag...)
		got, flagged := decode(t, r.stdout), decode(t, want.stdout)
		if r.code != want.code || got.OK != flagged.OK || got.Command != flagged.Command || !bytes.Equal(got.Data, flagged.Data) {
			t.Errorf("agent %v: got %+v, want %+v", withWord, r, want)
		}
		if strings.Contains(r.stdout+r.stderr, typed) {
			t.Errorf("%v: the typed word is echoed", withWord)
		}
	}
	if r := run(t, false, "help"); r.code != 0 || !strings.HasPrefix(r.stdout, "usage: cops <command>\n") {
		t.Errorf("cops help: %+v", r)
	}
}

// -h after "--", or as the value of a flag, is a word for the command, not
// a request for help: the command runs.
func TestHelpFlagAsAValueIsNotHelp(t *testing.T) {
	for _, args := range [][]string{{"policy", "check", "--file", "-h"}, {"policy", "check", "--", "-h"}, {"policy", "check", "--", "--help"}} {
		e := decode(t, run(t, true, args...).stdout)
		if e.Error == nil || e.Error.Code != "COMING_SOON" || e.Command != "policy check" {
			t.Errorf("%v: envelope = %+v, want the command to run (COMING_SOON)", args, e)
		}
	}
	// The positive case: help as its own flag is help.
	if e := decode(t, run(t, true, "blue", "check", "--policy=x", "-h").stdout); !e.OK {
		t.Errorf("check --policy=x -h: %+v, want help", e)
	}
}

// Every leaf the table has but no code behind answers COMING_SOON, exit 1,
// with the envelope of the command the caller typed.
func TestEveryLeafWithoutCodeAnswersComingSoon(t *testing.T) {
	built := map[string]bool{"version": true, "schema": true, "blue check": true, "red check": true, "update": true,
		"red grant add": true, "red grant list": true, "red grant remove": true, "red domain discover": true}
	n := 0
	for _, l := range Leaves() {
		if built[l.Command()] {
			continue
		}
		n++
		r := run(t, true, append(append([]string{}, l.Path...), "somename")...)
		if r.code != 1 {
			t.Errorf("%q exit = %d, want 1", l.Command(), r.code)
		}
		e := decode(t, r.stdout)
		if e.OK || e.Error == nil || e.Error.Code != "COMING_SOON" {
			t.Errorf("%q envelope = %+v, want error COMING_SOON", l.Command(), e)
			continue
		}
		if e.Command != l.Command() {
			t.Errorf("%q command = %q", l.Command(), e.Command)
		}
		if !strings.Contains(e.Error.Hint, "coming soon") {
			t.Errorf("%q hint = %q, want it to say the command is coming soon", l.Command(), e.Error.Hint)
		}
		if e.Meta.Contract != 1 || e.Meta.Version != "9.9.9" {
			t.Errorf("%q meta = %+v", l.Command(), e.Meta)
		}
	}
	if n < 100 {
		t.Fatalf("only %d coming-soon leaves ran; the table looks too small", n)
	}
}

func TestComingSoonForAPerson(t *testing.T) {
	r := run(t, false, "blue", "project", "git", "check")
	if r.code != 1 || r.stdout != "" {
		t.Fatalf("got %+v", r)
	}
	for _, want := range []string{"COMING_SOON", "coming soon"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr %q does not contain %q", r.stderr, want)
		}
	}
}

func TestSynonymRunsTheRealCommand(t *testing.T) {
	e := decode(t, run(t, true, "blue", "scan").stdout)
	if e.Command != "blue check" {
		t.Errorf("command = %q, want the table's word %q", e.Command, "blue check")
	}
}

func TestVersionCommand(t *testing.T) {
	e := decode(t, run(t, true, "version").stdout)
	var d struct{ Version string }
	if err := json.Unmarshal(e.Data, &d); err != nil || !e.OK || d.Version != "9.9.9" {
		t.Fatalf("envelope = %+v data = %s", e, e.Data)
	}
	r := run(t, false, "version")
	if r.code != 0 || r.stdout != "cops 9.9.9\n" {
		t.Fatalf("person: %+v", r)
	}
}

// A word after version is a usage error, as it is after schema.
func TestVersionTakesNothingAfterIt(t *testing.T) {
	for _, args := range [][]string{{"version", "hunter2"}, {"version", "--hunter2"}, {"version", "--", "hunter2"}} {
		r := run(t, true, args...)
		if e := decode(t, r.stdout); r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" || strings.Contains(r.stdout, "hunter2") {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

// A release build names the version and the commit it was built from; a
// build with no version stamped says it is a development build.
func TestVersionNamesTheBuild(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	for _, tt := range []struct {
		version, commit, text string
	}{
		{"v1.2.3", sha, "cops v1.2.3, commit " + sha + "\n"},
		{"dev", "", "cops dev: a development build, not a release\n"},
	} {
		env := func(agent bool) (Env, *bytes.Buffer) {
			var b bytes.Buffer
			return Env{Stdout: &b, Stderr: &bytes.Buffer{}, Version: tt.version, Commit: tt.commit, Agent: agent}, &b
		}
		e, b := env(false)
		if code := Run([]string{"version"}, e); code != 0 || b.String() != tt.text {
			t.Errorf("%s: person got %q (exit %d), want %q", tt.version, b.String(), code, tt.text)
		}
		e, b = env(true)
		Run([]string{"version"}, e)
		var d struct {
			Version string  `json:"version"`
			Commit  *string `json:"commit"`
		}
		if err := json.Unmarshal(decode(t, b.String()).Data, &d); err != nil || d.Version != tt.version || d.Commit == nil || *d.Commit != tt.commit {
			t.Errorf("%s: agent data %s, want version %q and commit %q", tt.version, b.String(), tt.version, tt.commit)
		}
	}
}

// builtCommands are the commands that work: the ones help and the default
// schema show. Every other command of the table answers COMING_SOON.
var builtCommands = []string{"update", "version", "schema", "blue check", "red check",
	"red grant add", "red grant list", "red grant remove", "red domain discover"}

type schemaEntry struct {
	Command string `json:"command"`
	Tier    string `json:"tier"`
	Built   *bool  `json:"built"`
}

func schema(t *testing.T, args ...string) []schemaEntry {
	t.Helper()
	r := run(t, true, append([]string{"schema"}, args...)...)
	if r.code != 0 {
		t.Fatalf("exit = %d: %s", r.code, r.stdout)
	}
	var d struct {
		Commands []schemaEntry `json:"commands"`
	}
	if err := json.Unmarshal(decode(t, r.stdout).Data, &d); err != nil {
		t.Fatal(err)
	}
	return d.Commands
}

// The default schema lists the commands that work, each with its tier, and
// nothing that answers COMING_SOON.
func TestSchemaListsTheBuiltCommands(t *testing.T) {
	var got []string
	for _, c := range schema(t) {
		got = append(got, c.Command)
		l, _, err := Resolve(strings.Fields(c.Command))
		if err != nil {
			t.Fatalf("%q: %v", c.Command, err)
		}
		if want, _ := TierOf(l.Key); c.Tier != want.String() {
			t.Errorf("schema says %q is %q, the tier table says %q", c.Command, c.Tier, want)
		}
		if c.Built == nil || !*c.Built {
			t.Errorf("%q: built = %v, want true", c.Command, c.Built)
		}
	}
	if !slices.Equal(got, builtCommands) {
		t.Errorf("schema lists %q, want %q", got, builtCommands)
	}
}

// With --coming-soon it lists every command of the table, each marked built
// or not, with its tier.
func TestSchemaComingSoonListsEveryCommand(t *testing.T) {
	got := map[string]schemaEntry{}
	for _, c := range schema(t, "--coming-soon") {
		got[c.Command] = c
	}
	if len(got) != len(Leaves()) {
		t.Errorf("schema has %d commands, table has %d", len(got), len(Leaves()))
	}
	for _, l := range Leaves() {
		c := got[l.Command()]
		if want, _ := TierOf(l.Key); c.Tier != want.String() {
			t.Errorf("schema says %q is %q, the tier table says %q", l.Command(), c.Tier, want)
		}
		if want := slices.Contains(builtCommands, l.Command()); c.Built == nil || *c.Built != want {
			t.Errorf("%q: built = %v, want %v", l.Command(), c.Built, want)
		}
	}
	text := run(t, false, "schema", "--coming-soon").stdout
	if !strings.Contains(text, "credential token add") || !strings.Contains(text, "coming soon") {
		t.Errorf("the text does not mark what is coming soon:\n%s", text)
	}
	if text := run(t, false, "schema").stdout; strings.Contains(text, "credential") || strings.Contains(text, "coming soon") {
		t.Errorf("the default text lists what is coming soon:\n%s", text)
	}
}

func TestSchemaUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"schema", "--nope"}, {"schema", "extra"}} {
		r := run(t, true, args...)
		if e := decode(t, r.stdout); r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

type helpAnswer struct {
	Usage    string   `json:"usage"`
	Tier     string   `json:"tier"`
	Built    *bool    `json:"built"`
	Commands []string `json:"commands"`
	Flags    []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Usage string `json:"usage"`
	} `json:"flags"`
}

func help(t *testing.T, args ...string) helpAnswer {
	t.Helper()
	r := run(t, true, args...)
	e := decode(t, r.stdout)
	if r.code != 0 || !e.OK {
		t.Fatalf("%v: %+v", args, r)
	}
	var h helpAnswer
	if err := json.Unmarshal(e.Data, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// Help lists only the words that lead to a built command.
func TestHelpShowsOnlyWhatIsBuilt(t *testing.T) {
	top := []string{"update", "version", "schema", "blue", "red"}
	for _, tt := range []struct {
		args, want []string
	}{
		{nil, top}, {[]string{"--help"}, top}, {[]string{"-h"}, top},
		{[]string{"blue", "--help"}, []string{"check"}},
		{[]string{"red", "-h"}, []string{"check", "grant", "domain"}},
	} {
		h := help(t, tt.args...)
		if !slices.Equal(h.Commands, tt.want) || h.Built == nil || !*h.Built {
			t.Errorf("%v: commands %q built %v, want %q and built", tt.args, h.Commands, h.Built, tt.want)
		}
	}
	if text := run(t, false, "--help").stdout; strings.Contains(text, "credential") || !strings.Contains(text, "cops schema --coming-soon") {
		t.Errorf("person's help:\n%s", text)
	}
}

// Help at the top says when the answer is JSON in place of text.
func TestHelpSaysWhenTheAnswerIsJSON(t *testing.T) {
	const line = "\nThis text is for a terminal. In a pipe or a file, or with COPS_AGENT=1, every answer is one line of JSON.\n"
	if text := run(t, false, "--help").stdout; !strings.HasSuffix(text, line) {
		t.Errorf("help does not end with %q:\n%s", line, text)
	}
}

// Help at the top has a line for every built command, the kinds that --only
// and --skip take, and what each tier means.
func TestHelpExplainsCommandsKindsAndTiers(t *testing.T) {
	text := run(t, false, "--help").stdout
	for _, l := range Leaves() {
		if handlers[l.Key] == nil {
			continue
		}
		about := usages[l.Key].about
		if about == "" {
			t.Errorf("%s has no line in help", l.Command())
		}
		if _, only := personOnly[l.Key]; only {
			about += " (needs a person at the terminal)"
		}
		if !slices.ContainsFunc(strings.Split(text, "\n"), func(line string) bool {
			return strings.HasPrefix(line, "  "+l.Command()+" ") && strings.HasSuffix(line, "  "+about)
		}) {
			t.Errorf("help has no line for %s:\n%s", l.Command(), text)
		}
	}
	for tier := TierRead; tier <= TierPerson; tier++ {
		if tierMeans[tier] == "" || !strings.Contains(text, "  "+tierMeans[tier]+"\n") {
			t.Errorf("help does not say what the tier %s means:\n%s", tier, text)
		}
	}
	for command, kinds := range map[string]string{"blue check": "secret, dependency, iac, workflow", "red check": "service, web, tls", "red domain discover": "domain"} {
		if !strings.Contains(text, "  "+kinds+"\n") {
			t.Errorf("help lacks the kinds of %s, %q:\n%s", command, kinds, text)
		}
		for _, f := range help(t, append(strings.Fields(command), "--help")...).Flags {
			if (f.Name == "--only" || f.Name == "--skip") && !strings.HasSuffix(f.Usage, ": "+kinds) {
				t.Errorf("%s %s = %q, want it to list %q", command, f.Name, f.Usage, kinds)
			}
		}
	}
	if text := run(t, false, "blue", "check", "--help").stdout; !strings.Contains(text, "tier: change ("+tierMeans[TierChange]+")\n") {
		t.Errorf("help of a command does not say what its tier means:\n%s", text)
	}
}

// Help says that a command is for a person exactly when an agent is refused
// it with a host and no saved permission, or, for a command that a saved
// permission or this machine opens to an agent, by its tier.
func TestHelpSaysWhichCommandsRefuseAnAgent(t *testing.T) {
	for _, command := range []string{"red grant add", "red grant remove", "red grant list", "red check", "red domain discover"} {
		words := strings.Fields(command)
		args := words
		if command != "red grant list" {
			args = append(slices.Clone(words), "nobody.example")
		}
		refused := run(t, true, args...).code == out.ExitPolicy
		text := run(t, false, append(slices.Clone(words), "--help")...).stdout
		says := strings.Contains(text, "needs a person at the terminal; an agent is refused\n") || strings.Contains(text, "tier: person (needs a person's yes")
		if says != refused {
			t.Errorf("%s: an agent is refused = %v, help says so = %v:\n%s", command, refused, says, text)
		}
	}
}

// The fields help has for an agent beside usage, commands and flags.
func TestHelpAnswerHasItsExplanations(t *testing.T) {
	type line struct {
		Command, Arg, About string
		Kinds               []string
		PersonOnly          bool `json:"person_only"`
	}
	var d struct {
		About      []line
		Tiers      []struct{ Name, Means string }
		TierMeans  string `json:"tier_means"`
		PersonOnly bool   `json:"person_only"`
	}
	if err := json.Unmarshal(decode(t, run(t, true, "--help").stdout).Data, &d); err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, l := range d.About {
		commands = append(commands, l.Command)
		if l.About == "" || l.PersonOnly != (l.Command == "red grant add" || l.Command == "red grant remove") {
			t.Errorf("line = %+v", l)
		}
		if l.Command == "blue check" && (l.Arg != "[FOLDER]" || !slices.Equal(l.Kinds, []string{"secret", "dependency", "iac", "workflow"})) {
			t.Errorf("blue check = %+v", l)
		}
	}
	if !slices.Equal(commands, builtCommands) {
		t.Errorf("about names %q, want %q", commands, builtCommands)
	}
	var tiers []string
	for _, tier := range d.Tiers {
		tiers = append(tiers, tier.Name)
		if tier.Means == "" {
			t.Errorf("the tier %s has no meaning", tier.Name)
		}
	}
	if want := []string{"read", "change", "protected", "dangerous", "safety", "person"}; !slices.Equal(tiers, want) {
		t.Errorf("tiers = %q, want %q", tiers, want)
	}
	if err := json.Unmarshal(decode(t, run(t, true, "red", "grant", "add", "--help").stdout).Data, &d); err != nil {
		t.Fatal(err)
	}
	if d.TierMeans != tierMeans[TierSafety] || !d.PersonOnly {
		t.Errorf("red grant add: tier_means %q, person_only %v", d.TierMeans, d.PersonOnly)
	}
}

// Help of a command, or of a group, that is coming soon says so and lists
// nothing under it.
func TestHelpOfWhatIsComingSoonSaysSo(t *testing.T) {
	for _, args := range [][]string{
		{"credential", "--help"}, {"blue", "project", "--help"}, {"blue", "project", "git", "-h"},
		{"credential", "token", "add", "--help"}, {"blue", "project", "git", "check", "api", "--help"},
	} {
		h := help(t, args...)
		if h.Built == nil || *h.Built || len(h.Commands) != 0 || len(h.Flags) != 0 {
			t.Errorf("%v: %+v, want coming soon and nothing listed", args, h)
		}
		r := run(t, false, args...)
		if r.code != 0 || !strings.Contains(r.stdout, "coming soon") || strings.Contains(r.stdout, "commands:") {
			t.Errorf("person %v: %+v", args, r)
		}
	}
	if h := help(t, "credential", "token", "add", "--help"); h.Usage != "cops credential token add [NAME] [flags]" || h.Tier != "change" {
		t.Errorf("leaf that is coming soon: %+v", h)
	}
}

// A usage error offers only the words that lead to a built command, and
// says when nothing under the words typed is built.
func TestUsageErrorsNameOnlyBuiltWords(t *testing.T) {
	for _, tt := range []struct {
		args     []string
		has, not string
	}{
		{[]string{"nope"}, "choose one of update, version, schema, blue, red", "credential"},
		{[]string{"blue", "nope"}, "choose one of check", "project"},
		{[]string{"blue"}, "choose one of check", "project"},
		{[]string{"credential"}, "coming soon", "password"},
		{[]string{"blue", "project", "nope"}, "coming soon", "git"},
	} {
		r := run(t, true, tt.args...)
		e := decode(t, r.stdout)
		if r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" {
			t.Fatalf("%v: %+v", tt.args, r)
		}
		if !strings.Contains(e.Error.Message, tt.has) || strings.Contains(e.Error.Message, tt.not) {
			t.Errorf("%v: message %q, want %q and not %q", tt.args, e.Error.Message, tt.has, tt.not)
		}
	}
}

// A command that is built says in help how it is called; a row for one
// that is coming soon would be shown nowhere.
func TestEveryBuiltCommandHasAUsage(t *testing.T) {
	for k := range handlers {
		if _, ok := usages[k]; !ok {
			t.Errorf("%+v is built and has no usage row", k)
		}
	}
	for k := range usages {
		if handlers[k] == nil {
			t.Errorf("%+v has a usage row and is coming soon", k)
		}
	}
}

// Help of a built command says what it takes: the word after it and every
// flag it reads, from the flag set it parses.
func TestHelpOfABuiltCommandNamesItsArgumentAndFlags(t *testing.T) {
	for _, tt := range []struct {
		command, usage string
		flags          []string
	}{
		{"blue check", "cops blue check [FOLDER] [flags]", []string{"--advisories", "--history", "--only", "--skip", "--timeout"}},
		{"red check", "cops red check HOST [flags]", []string{"--mode", "--only", "--rate", "--skip", "--templates", "--timeout"}},
		{"update", "cops update [flags]", []string{"--data", "--timeout"}},
		{"schema", "cops schema [flags]", []string{"--coming-soon"}},
		{"version", "cops version", nil},
	} {
		h := help(t, append(strings.Fields(tt.command), "--help")...)
		var names []string
		for _, f := range h.Flags {
			names = append(names, f.Name)
			if f.Usage == "" {
				t.Errorf("%s %s has no text", tt.command, f.Name)
			}
		}
		if h.Usage != tt.usage || !slices.Equal(names, tt.flags) || h.Built == nil || !*h.Built {
			t.Errorf("%s: usage %q flags %q built %v, want %q %q built", tt.command, h.Usage, names, h.Built, tt.usage, tt.flags)
		}
		text := run(t, false, append(strings.Fields(tt.command), "--help")...).stdout
		for _, w := range append([]string{"usage: " + tt.usage}, tt.flags...) {
			if !strings.Contains(text, w) {
				t.Errorf("%s: the text lacks %q:\n%s", tt.command, w, text)
			}
		}
	}
}

// The text of every flag starts two spaces after the widest flag with its
// value, also when that flag takes no value.
func TestHelpLinesUpTheTextOfTheFlags(t *testing.T) {
	for _, command := range []string{"blue check", "red check", "update", "schema"} {
		text := run(t, false, append(strings.Fields(command), "--help")...).stdout
		_, block, _ := strings.Cut(text, "\nflags:\n")
		block, _, _ = strings.Cut(block, "\n\n")
		var names []string
		var lines []string
		width := 0
		for _, f := range help(t, append(strings.Fields(command), "--help")...).Flags {
			name := strings.TrimSpace(f.Name + " " + f.Value)
			names = append(names, name)
			lines = append(lines, f.Usage)
			width = max(width, len(name))
		}
		var want strings.Builder
		for i, name := range names {
			want.WriteString("  " + name + strings.Repeat(" ", width-len(name)+2) + lines[i] + "\n")
		}
		if strings.TrimSuffix(block, "\n")+"\n" != want.String() {
			t.Errorf("%s: flags are\n%q\nwant\n%q", command, block, want.String())
		}
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	r := run(t, true, "nope")
	e := decode(t, r.stdout)
	if r.code != 2 || e.OK || e.Error == nil || e.Error.Code != "USAGE" {
		t.Fatalf("got %+v %+v", r, e)
	}
	r = run(t, false, "nope")
	if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "unknown command") {
		t.Fatalf("person: %+v", r)
	}
}

func TestHelpListsTheNextWords(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{nil, []string{"blue", "red", "schema", "update"}},
		{[]string{"--help"}, []string{"blue", "red", "schema", "update"}},
		{[]string{"blue", "--help"}, []string{"check"}},
		{[]string{"blue", "check", "--help"}, []string{"cops blue check [FOLDER]", "tier: change"}},
		{[]string{"blue", "check", "api", "--help"}, []string{"cops blue check [FOLDER]"}},
	}
	for _, tt := range tests {
		r := run(t, false, tt.args...)
		if r.code != 0 || r.stderr != "" {
			t.Errorf("%v: %+v", tt.args, r)
		}
		for _, w := range tt.want {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("%v: help %q lacks %q", tt.args, r.stdout, w)
			}
		}
	}
}

// An agent reads one envelope on stdout, also for help.
func TestHelpForAnAgentIsAnEnvelope(t *testing.T) {
	r := run(t, true, "blue", "--help")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	e := decode(t, r.stdout)
	var d struct {
		Usage    string   `json:"usage"`
		Commands []string `json:"commands"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if !e.OK || e.Command != "blue" || d.Usage != "cops blue <command>" || !slices.Contains(d.Commands, "check") {
		t.Errorf("envelope = %+v data = %+v", e, d)
	}

	e = decode(t, run(t, true, "blue", "check", "--help").stdout)
	var leaf struct {
		Usage string `json:"usage"`
		Tier  string `json:"tier"`
	}
	if err := json.Unmarshal(e.Data, &leaf); err != nil {
		t.Fatal(err)
	}
	if !e.OK || e.Command != "blue check" || leaf.Usage != "cops blue check [FOLDER] [flags]" || leaf.Tier != "change" {
		t.Errorf("leaf envelope = %+v data = %+v", e, leaf)
	}
}

// --help does not turn a word that is not in the table into a command.
func TestHelpForAnUnknownCommandIsAUsageError(t *testing.T) {
	for _, args := range [][]string{{"nope", "--help"}, {"blue", "project", "nope", "-h"}, {"-h", "blue", "project", "git", "nope"}} {
		r := run(t, false, args...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "USAGE") {
			t.Errorf("person %v: %+v", args, r)
		}
		r = run(t, true, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.OK || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("agent %v: %+v %+v", args, r, e)
		}
	}
}

// A word that is not in the table may be a secret typed in the wrong place.
// It is never printed back, on stdout or stderr, in either mode; the
// envelope names only the words that were found in the table.
func TestTypedWordsThatAreNotInTheTableAreNeverEchoed(t *testing.T) {
	// Built from parts, so this file holds no whole value a scanner takes
	// for a key.
	const secret = "gh" + "p_" + "k3EpTh1sS3cretOut0fTheOutput"
	tests := []struct {
		args    []string
		command string
	}{
		{[]string{secret}, ""},
		{[]string{"blue", "project", secret}, "blue project"},
		{[]string{"blue", "project", "git", secret, "api"}, "blue project git"},
		{[]string{secret, "--help"}, ""},
		{[]string{"blue", "project", secret, "-h"}, "blue project"},
		{[]string{"--token=" + secret}, ""},
		{[]string{"blue", "project", "git", "check", secret}, "blue project git check"},
	}
	for _, tt := range tests {
		for _, agent := range []bool{true, false} {
			r := run(t, agent, tt.args...)
			if r.code == 0 {
				t.Errorf("agent=%v %v: exit 0, want an error", agent, tt.args)
			}
			if strings.Contains(r.stdout+r.stderr, secret) {
				t.Errorf("agent=%v %v: the typed word is echoed: %+v", agent, tt.args, r)
			}
			if agent {
				if e := decode(t, r.stdout); e.Command != tt.command {
					t.Errorf("%v: command = %q, want %q", tt.args, e.Command, tt.command)
				}
			}
		}
	}
}

// A leaf without a tier would run with no protection, so Run stops it before
// any code behind it runs.
func TestRunStopsALeafWithoutATier(t *testing.T) {
	fake := Key{Verb: "fake"}
	ran := 0
	rt := router{
		tree: buildTree([]Leaf{{Path: []string{"fake"}, Key: fake}}),
		handlers: map[Key]handler{fake: func(call) (Result, *out.Error) {
			ran++
			return Result{Text: "ran\n"}, nil
		}},
	}
	for _, agent := range []bool{true, false} {
		var stdout, stderr bytes.Buffer
		rt.tierOf = func(Key) (Tier, bool) { return 0, false }
		code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, Version: "9.9.9", Agent: agent})
		if code != out.ExitPolicy || ran != 0 {
			t.Fatalf("agent=%v: exit = %d, handler ran %d times; want exit %d and no run", agent, code, ran, out.ExitPolicy)
		}
		if agent {
			if e := decode(t, stdout.String()); e.OK || e.Error == nil || e.Error.Code != "POLICY" || e.Command != "fake" {
				t.Errorf("envelope = %+v", e)
			}
		} else if !strings.Contains(stderr.String(), "POLICY") {
			t.Errorf("stderr = %q", stderr.String())
		}

		// The same leaf with a tier runs.
		stdout.Reset()
		rt.tierOf = func(Key) (Tier, bool) { return TierRead, true }
		if code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, Agent: agent}); code != 0 || ran != 1 {
			t.Fatalf("agent=%v: with a tier exit = %d, ran = %d; want 0 and 1", agent, code, ran)
		}
		ran = 0
	}
}

// --version is the whole command: with a word after it, it is no command.
func TestRunVersionFlagStandsAlone(t *testing.T) {
	r := run(t, true, "--version", "blue")
	if e := decode(t, r.stdout); r.code != out.ExitUsage || e.Error == nil || e.Error.Code != "USAGE" {
		t.Errorf("got %+v, want a usage error", r)
	}
}

// oneCommand is a router with the one command "fake", of the tier and with the
// handler given.
func oneCommand(tier Tier, h handler) router {
	k := Key{Verb: "fake"}
	return router{
		tree:     buildTree([]Leaf{{Path: []string{"fake"}, Key: k}}),
		tierOf:   func(Key) (Tier, bool) { return tier, tier != 0 },
		handlers: map[Key]handler{k: h},
	}
}

// A command gets the words after its name and what it needs from the process.
// What it says goes to stderr, its answer to stdout, and its exit code stays.
func TestRunHandsTheCallToItsCommand(t *testing.T) {
	for _, agent := range []bool{false, true} {
		var got call
		rt := oneCommand(TierRead, func(c call) (Result, *out.Error) {
			got = c
			c.say("please wait")
			return Result{Data: "answer", Text: "answer\n", Exit: out.ExitGateFailed}, nil
		})
		var stdout, stderr bytes.Buffer
		code := rt.run([]string{"fake", "name", "--flag"}, Env{Stdout: &stdout, Stderr: &stderr, Version: "v1.2.3", Commit: "c1", Agent: agent,
			Confirm: func(host, question string) bool { return host == "h" && question == "q" }})
		if code != out.ExitGateFailed || stderr.String() != "please wait\n" {
			t.Errorf("agent %v: exit %d, stderr %q", agent, code, stderr.String())
		}
		if got.leaf.Command() != "fake" || !slices.Equal(got.rest, []string{"name", "--flag"}) || got.version != "v1.2.3" || got.commit != "c1" || got.agent != agent {
			t.Errorf("agent %v: the command got %+v", agent, got)
		}
		if !got.confirm("h", "q") || !got.built(got.leaf) || got.built(Leaf{Key: Key{Verb: "other"}}) {
			t.Errorf("agent %v: the command cannot ask, or is told wrongly what is built", agent)
		}
		if agent {
			if e := decode(t, stdout.String()); !e.OK || string(e.Data) != `"answer"` || strings.Count(stdout.String(), "\n") != 1 {
				t.Errorf("stdout = %q, want the answer on one line", stdout.String())
			}
		} else if stdout.String() != "answer\n" {
			t.Errorf("stdout = %q, want the text", stdout.String())
		}
	}
}

// fullDisk takes no byte.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("the disk is full") }

// An answer that could not be written is an error, also when the command
// ended well.
func TestRunFailsWhenTheAnswerIsNotWritten(t *testing.T) {
	var stderr bytes.Buffer
	code := Run([]string{"version"}, Env{Stdout: fullDisk{}, Stderr: &stderr, Version: "9.9.9", Agent: true})
	if want := "cops: writing the result: the disk is full\n"; code != out.ExitError || stderr.String() != want {
		t.Errorf("exit %d, stderr %q; want exit %d and %q", code, stderr.String(), out.ExitError, want)
	}
}

// A person reads the code, the message and a hint on stderr: the hint of the
// error, or that of its exit code when it has none.
func TestErrorAnswerForAPerson(t *testing.T) {
	never := func(call) (Result, *out.Error) {
		t.Error("the command ran")
		return Result{}, nil
	}
	for _, tt := range []struct {
		name string
		rt   router
		args []string
		code int
		want string
	}{
		{"a hint of its own", tableRouter, []string{"policy", "check"}, out.ExitError,
			"cops: COMING_SOON: policy check is coming soon\nhint: the command exists and is coming soon\n"},
		{"no hint of its own", oneCommand(TierDangerous, never), []string{"fake"}, out.ExitPolicy,
			"cops: NEEDS_PERSON: fake needs a person, and cannot ask for one yet\nhint: stop and tell the user what you want to do and why; no flag lifts this stop for an agent\n"},
		{"no tier", oneCommand(0, never), []string{"fake"}, out.ExitPolicy,
			"cops: POLICY: fake has no safety tier, so it does not run\nhint: this is a bug in cops: the command has no safety tier; report it, no flag lifts this stop\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := tt.rt.run(tt.args, Env{Stdout: &stdout, Stderr: &stderr})
			if code != tt.code || stdout.Len() != 0 || stderr.String() != tt.want {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and %q", code, stdout.String(), stderr.String(), tt.code, tt.want)
			}
		})
	}
}

// A command for a person needs both: a caller that is no agent, and a terminal
// to ask at. An agent with a terminal is refused and nobody is asked.
func TestAgentCannotUseAPersonsTerminal(t *testing.T) {
	const want = "NEEDS_PERSON: saving a permission to test a target is a person's decision; an agent cannot do it. Run this at a terminal"
	add := Key{Scope: "grant", Verb: "add"}
	for _, tt := range []struct {
		name string
		c    call
	}{
		{"an agent", call{agent: true}}, {"an agent at a terminal", call{agent: true, confirm: yes}}, {"no terminal", call{}},
	} {
		if err := refuseAgent(tt.c, add); err == nil || err.Error() != want {
			t.Errorf("%s: err = %v, want %s", tt.name, err, want)
		}
	}
	if err := refuseAgent(call{confirm: yes}, add); err != nil {
		t.Errorf("a person at a terminal: %v", err)
	}

	t.Setenv("COPS_HOME", t.TempDir())
	asked := false
	var stdout, stderr bytes.Buffer
	code := Run([]string{"red", "grant", "add", "host.example"}, Env{Stdout: &stdout, Stderr: &stderr, Agent: true,
		Confirm: func(string, string) bool { asked = true; return true }})
	if _, found, err := grantFor("host.example"); code != out.ExitPolicy || asked || found || err != nil {
		t.Errorf("exit %d, asked %v, saved %v (%v); want exit %d and nothing saved", code, asked, found, err, out.ExitPolicy)
	}
}

// Each command of the schema has its own words in the right fields, and one
// line in the text.
func TestSchemaNamesThePartsOfACommand(t *testing.T) {
	data := run(t, true, "schema", "--coming-soon").stdout
	for _, want := range []string{
		`{"command":"red grant list","scope":"grant","verb":"list","tier":"read","built":true}`,
		`{"command":"blue project git hook uninstall","scope":"project","area":"hook","verb":"uninstall","tier":"safety","built":false}`,
	} {
		if !strings.Contains(data, want) {
			t.Errorf("the schema lacks %s", want)
		}
	}
	text := run(t, false, "schema", "--coming-soon").stdout
	for _, want := range []string{"\nread       red grant list\n", "\nsafety     blue project git hook uninstall  (coming soon)\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks the line %q:\n%s", want, text)
		}
	}
}

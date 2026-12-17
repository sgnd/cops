package cli

import (
	"bytes"
	"encoding/json"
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

// -h after "--", or as the value of a flag, is a word for the command, not
// a request for help: the command runs.
func TestHelpFlagAsAValueIsNotHelp(t *testing.T) {
	for _, args := range [][]string{{"policy", "check", "--file", "-h"}, {"policy", "check", "--", "-h"}, {"policy", "check", "--", "--help"}} {
		e := decode(t, run(t, true, args...).stdout)
		if e.Error == nil || e.Error.Code != "NOT_BUILT" || e.Command != "policy check" {
			t.Errorf("%v: envelope = %+v, want the command to run (NOT_BUILT)", args, e)
		}
	}
	// The positive case: help as its own flag is help.
	if e := decode(t, run(t, true, "blue", "check", "--policy=x", "-h").stdout); !e.OK {
		t.Errorf("check --policy=x -h: %+v, want help", e)
	}
}

// Every leaf the table has but no code behind answers NOT_BUILT, exit 1,
// with the envelope of the command the caller typed.
func TestEveryUnbuiltLeafAnswersNotBuilt(t *testing.T) {
	built := map[string]bool{"version": true, "schema": true, "blue check": true, "red check": true, "update": true}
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
		if e.OK || e.Error == nil || e.Error.Code != "NOT_BUILT" {
			t.Errorf("%q envelope = %+v, want error NOT_BUILT", l.Command(), e)
			continue
		}
		if e.Command != l.Command() {
			t.Errorf("%q command = %q", l.Command(), e.Command)
		}
		if !strings.Contains(e.Error.Hint, "not built yet") {
			t.Errorf("%q hint = %q, want it to say the command is not built yet", l.Command(), e.Error.Hint)
		}
		if e.Meta.Contract != 1 || e.Meta.Version != "9.9.9" {
			t.Errorf("%q meta = %+v", l.Command(), e.Meta)
		}
	}
	if n < 100 {
		t.Fatalf("only %d unbuilt leaves ran; the table looks too small", n)
	}
}

func TestNotBuiltForAPerson(t *testing.T) {
	r := run(t, false, "blue", "project", "git", "check")
	if r.code != 1 || r.stdout != "" {
		t.Fatalf("got %+v", r)
	}
	for _, want := range []string{"NOT_BUILT", "not built yet"} {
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

func TestSchemaListsEveryLeafWithItsTier(t *testing.T) {
	r := run(t, true, "schema")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s", r.code, r.stdout)
	}
	e := decode(t, r.stdout)
	var d struct {
		Commands []struct {
			Command string `json:"command"`
			Tier    string `json:"tier"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range d.Commands {
		got[c.Command] = c.Tier
	}
	if len(got) != len(Leaves()) {
		t.Errorf("schema has %d commands, table has %d", len(got), len(Leaves()))
	}
	for _, l := range Leaves() {
		want, _ := TierOf(l.Key)
		if got[l.Command()] != want.String() {
			t.Errorf("schema says %q is %q, the tier table says %q", l.Command(), got[l.Command()], want)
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
		{nil, []string{"blue", "red", "credential", "doctor"}},
		{[]string{"--help"}, []string{"blue", "red", "credential", "doctor"}},
		{[]string{"blue", "project", "--help"}, []string{"git", "folder"}},
		{[]string{"blue", "project", "git", "-h"}, []string{"add", "hook", "check"}},
		{[]string{"blue", "project", "git", "check", "--help"}, []string{"cops blue project git check", "tier: change"}},
		{[]string{"blue", "project", "git", "check", "api", "--help"}, []string{"cops blue project git check"}},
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
	r := run(t, true, "blue", "project", "git", "--help")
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
	if !e.OK || e.Command != "blue project git" || d.Usage != "cops blue project git <command>" || !slices.Contains(d.Commands, "hook") {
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
	if !e.OK || e.Command != "blue check" || leaf.Usage != "cops blue check [NAME] [flags]" || leaf.Tier != "change" {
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
	const secret = "ghp_k3EpTh1sS3cretOut0fTheOutput"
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

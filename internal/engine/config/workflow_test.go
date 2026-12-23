package config

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

// wf is a small workflow with job-level permissions and one step.
func wf(on, step string) string {
	return "on: " + on + "\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + step
}

// envWF is a workflow on issues with env at the workflow (top), job and
// step level and one run: step. job is indented for a job's keys, step
// goes right after the step's "- ".
func envWF(top, job, step, run string) string {
	return "on: issues\npermissions: {}\n" + top + "jobs:\n  a:\n    runs-on: x\n" + job +
		"    steps:\n      - " + step + "run: " + run + "\n"
}

// Each check has a workflow it reports and one it does not.
func TestWorkflowChecks(t *testing.T) {
	for _, tc := range []struct {
		name, rule, src string
		want            bool
	}{
		{"tag", ruleUnpinnedAction, wf("push", "      - uses: fake-org/fake-action@v1\n"), true},
		{"branch", ruleUnpinnedAction, wf("push", "      - uses: fake-org/fake-action/sub@main\n"), true},
		{"no ref", ruleUnpinnedAction, wf("push", "      - uses: fake-org/fake-action\n"), true},
		{"short SHA", ruleUnpinnedAction, wf("push", "      - uses: fake-org/fake-action@0123456\n"), true},
		{"reusable workflow", ruleUnpinnedAction, "on: push\npermissions: {}\njobs:\n  call:\n    uses: fake-org/fake-repo/.github/workflows/x.yml@v2\n", true},
		{"full SHA", ruleUnpinnedAction, wf("push", "      - uses: fake-org/fake-action@"+sha+" # v1\n"), false},
		{"first party", ruleUnpinnedAction, wf("push", "      - uses: actions/checkout@v4\n"), false},
		{"local", ruleUnpinnedAction, wf("push", "      - uses: ./.github/actions/fake\n"), false},
		{"docker", ruleUnpinnedAction, wf("push", "      - uses: docker://fake/image:1\n"), false},

		{"checkout head sha", rulePRTargetCheckout, wf("pull_request_target", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"), true},
		{"checkout head repo", rulePRTargetCheckout, wf("[pull_request_target]", "      - uses: actions/checkout@v4\n        with:\n          repository: ${{github.event.pull_request.head.repo.full_name}}\n"), true},
		{"gh pr checkout", rulePRTargetCheckout, wf("{pull_request_target: {types: [opened]}}", "      - run: gh pr checkout 1\n"), true},
		{"git fetch refs/pull", rulePRTargetCheckout, wf("pull_request_target", "      - run: git fetch origin refs/pull/1/head && git checkout FETCH_HEAD\n"), true},
		{"base checkout", rulePRTargetCheckout, wf("pull_request_target", "      - uses: actions/checkout@v4\n"), false},
		{"head on pull_request", rulePRTargetCheckout, wf("pull_request", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"), false},

		{"none set", ruleDefaultPerms, "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n", true},
		{"write-all on top", ruleDefaultPerms, "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n", true},
		{"write-all on a job", ruleDefaultPerms, "on: push\njobs:\n  a:\n    permissions: write-all\n    runs-on: x\n    steps:\n      - run: true\n", true},
		{"one job without", ruleDefaultPerms, "on: push\njobs:\n  a:\n    permissions: {contents: read}\n    runs-on: x\n    steps: [{run: 'true'}]\n  b:\n    runs-on: x\n    steps: [{run: 'true'}]\n", true},
		{"on top", ruleDefaultPerms, wf("push", "      - run: true\n"), false},
		{"on every job", ruleDefaultPerms, "on: push\njobs:\n  a:\n    permissions:\n      contents: read\n    runs-on: x\n    steps: [{run: 'true'}]\n", false},

		{"issue title", ruleScriptInjection, wf("issues", "      - run: echo \"${{ github.event.issue.title }}\"\n"), true},
		{"head_ref", ruleScriptInjection, wf("pull_request", "      - run: |\n          git push origin ${{ github.head_ref }}\n"), true},
		{"PR body, spaced", ruleScriptInjection, wf("pull_request", "      - run: echo ${{github.event.pull_request.body}}\n"), true},
		{"commit message", ruleScriptInjection, wf("push", "      - run: echo '${{ github.event.head_commit.message }}'\n"), true},
		{"head ref", ruleScriptInjection, wf("pull_request", "      - run: echo ${{ github.event.pull_request.head.ref }}\n"), true},
		{"github-script", ruleScriptInjection, wf("issue_comment", "      - uses: actions/github-script@v7\n        with:\n          script: console.log(\"${{ github.event.comment.body }}\")\n"), true},
		{"index syntax", ruleScriptInjection, wf("issues", "      - run: echo ${{ github['event']['issue']['title'] }}\n"), true},
		{"mixed index syntax", ruleScriptInjection, wf("issues", "      - run: echo ${{ github.event[\"issue\"].title }}\n"), true},
		{"toJSON of an event object", ruleScriptInjection, wf("issues", "      - run: echo '${{ toJSON(github.event.issue) }}'\n"), true},
		{"}} inside a string", ruleScriptInjection, wf("issues", "      - run: echo \"${{ format('}}{0}', github.event.issue.title) }}\"\n"), true},
		{"commit by index", ruleScriptInjection, wf("push", "      - run: echo \"${{ github.event.commits[0].message }}\"\n"), true},
		{"toJSON of a safe value", ruleScriptInjection, wf("push", "      - run: echo '${{ toJSON(github.sha) }}'\n"), false},
		{"expression over two lines", ruleScriptInjection, wf("issues", "      - run: |\n          echo \"${{\n            github.event.issue.title }}\"\n"), true},
		{"env at workflow level", ruleScriptInjection, envWF("env:\n  T: ${{ github.event.issue.title }}\n", "", "", "echo ${{ env.T }}"), true},
		{"env at job level", ruleScriptInjection, envWF("", "    env:\n      T: ${{ github.event.pull_request.body }}\n", "", "echo ${{ env.t }}"), true},
		{"env at step level, index syntax", ruleScriptInjection, envWF("", "", "env: {T: '${{ github.head_ref }}'}\n        ", "echo ${{ env['T'] }}"), true},
		{"env set from tainted env", ruleScriptInjection, envWF("env:\n  A: ${{ github.event.issue.title }}\n", "    env:\n      B: ${{ env.A }}\n", "", "echo ${{ env.B }}"), true},
		{"tainted env used safely", ruleScriptInjection, envWF("env:\n  T: ${{ github.event.issue.title }}\n", "", "", "echo \"$T\""), false},
		{"tainted env set again", ruleScriptInjection, envWF("env:\n  T: ${{ github.event.issue.title }}\n", "", "env: {T: fixed}\n        ", "echo ${{ env.T }}"), false},
		{"tainted env set again in another case", ruleScriptInjection, envWF("", "    env:\n      T: ${{ github.event.issue.title }}\n", "env: {t: fixed}\n        ", "echo ${{ env.T }}"), true},
		{"safe env", ruleScriptInjection, envWF("env:\n  T: ${{ github.sha }}\n", "", "", "echo ${{ env.T }}"), false},
		{"through env", ruleScriptInjection, wf("issues", "      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n"), false},
		{"a number", ruleScriptInjection, wf("pull_request", "      - run: echo ${{ github.event.pull_request.number }}\n"), false},
		{"sha", ruleScriptInjection, wf("push", "      - run: echo ${{ github.sha }}\n"), false},

		{"secrets inherit", ruleSecretsInherit, "on: push\npermissions: {}\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n", true},
		{"named secrets", ruleSecretsInherit, "on: push\npermissions: {}\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n    secrets:\n      fake: ${{ secrets.FAKE }}\n", false},

		{"self-hosted on PR", ruleSelfHostedOnPR, "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps: [{run: 'true'}]\n", true},
		{"self-hosted label map", ruleSelfHostedOnPR, "on: [push, pull_request_target]\npermissions: {}\njobs:\n  a:\n    runs-on: {group: g, labels: self-hosted}\n    steps: [{run: 'true'}]\n", true},
		{"Self-Hosted in another case", ruleSelfHostedOnPR, "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: [Self-Hosted]\n    steps: [{run: 'true'}]\n", true},
		{"self-hosted on push", ruleSelfHostedOnPR, "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: self-hosted\n    steps: [{run: 'true'}]\n", false},
		{"hosted on PR", ruleSelfHostedOnPR, "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]\n", false},
	} {
		t.Run(tc.rule+"/"+tc.name, func(t *testing.T) {
			fs, err := workflow(tc.src)
			if err != nil {
				t.Fatalf("does not parse: %v", err)
			}
			for _, f := range fs {
				if err := f.Validate(); err != nil {
					t.Fatalf("finding %s is not valid: %v", f.Rule, err)
				}
				if f.Locations[0].Line == 0 {
					t.Errorf("finding %s has no line", f.Rule)
				}
			}
			if got := hasRule(fs, tc.rule); got != tc.want {
				t.Errorf("%s reported = %v, want %v (rules %v)", tc.rule, got, tc.want, rulesOf(fs))
			}
		})
	}
}

// YAML that could mean something else to GitHub than to this reader, or
// that costs too much, fails the engine: never a skipped file.
func TestOddWorkflowsFail(t *testing.T) {
	ok := wf("push", "      - run: true\n")
	deepMap := "on: push\njobs:\n"
	for i := 0; i < 80; i++ {
		deepMap += strings.Repeat("  ", i+1) + "k:\n"
	}
	bomb := "on: push\na: &a [x,x,x,x,x,x,x,x,x,x]\n"
	prev := "a"
	for i, n := range "bcdefghi" {
		bomb += string(n) + ": &" + string(n) + " [" + strings.Repeat("*"+prev+",", 9) + "*" + prev + "]\n"
		prev = string(n)
		_ = i
	}
	// The expanded alias sits under a key no check reads, so only the
	// node budget can refuse the file.
	bomb += "jobs: {}\nz: *i\n"
	// An anchor 40 levels deep, used by an alias 40 levels deep: each
	// tree is in the depth limit, the expanded one is not.
	deepAlias := "on: push\njobs: {}\nd: &d " + strings.Repeat("{k: ", 40) + "x" + strings.Repeat("}", 40) + "\n" +
		"u: " + strings.Repeat("{k: ", 40) + "*d" + strings.Repeat("}", 40) + "\n"
	for name, src := range map[string]string{
		"duplicate key":            "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: 'true'}]\n  a:\n    runs-on: x\n    steps: [{uses: fake/x@v1}]\n",
		"duplicate key quoted":     "on: push\n'on': pull_request_target\njobs: {}\n",
		"merge key":                "on: push\nx: &d {runs-on: y}\njobs:\n  a:\n    <<: *d\n    steps: [{run: 'true'}]\n",
		"second document":          ok + "---\n" + wf("push", "      - uses: fake-org/fake-action@v1\n"),
		"directive":                "%YAML 1.2\n---\n" + ok,
		"binary tag":               "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: !!binary ZmFrZQ==\n",
		"custom tag":               "on: !fake push\njobs: {}\n",
		"str tag":                  "on: !!str push\njobs: {}\n",
		"complex key":              "? [on]\n: push\njobs: {}\n",
		"undefined alias":          "on: *nope\njobs: {}\n",
		"self alias":               "on: push\njobs: &j {a: *j}\n",
		"deep brackets":            "on: push\njobs: " + strings.Repeat("[", 200_000) + strings.Repeat("]", 200_000) + "\n",
		"deep mapping":             deepMap,
		"NUL byte":                 "on: push\x00\njobs: {}\n",
		"not UTF-8":                "on: \xff\njobs: {}\n",
		"binary garbage":           "\x7fELF\x02\x01\x01\x00\x00\x00\x00",
		"garbage text":             "\t\t:\n{[:-?\n",
		"empty":                    "",
		"only a comment":           "# fake\n",
		"a list":                   "- on\n- jobs\n",
		"no jobs":                  "on: push\n",
		"no on":                    "jobs: {}\n",
		"jobs is a list":           "on: push\njobs: [a]\n",
		"steps is a mapping":       "on: push\njobs: {a: {runs-on: x, steps: {run: x}}}\n",
		"run is a list":            "on: push\njobs: {a: {runs-on: x, steps: [{run: [x]}]}}\n",
		"uses is a mapping":        "on: push\njobs: {a: {runs-on: x, steps: [{uses: {a: b}}]}}\n",
		"control chars in a key":   "on: push\njobs:\n  \x1b[31m: {}\n",
		"unclosed flow":            "on: [push\njobs: {}\n",
		"tab indentation mistakes": "on: push\njobs:\n\ta: {}\n",
		"deep block sequences":     "on: push\njobs: {}\nx:\n" + strings.Repeat("- ", 100_000) + "x\n",
		"huge indentation":         "on: push\njobs: {}\nx:\n" + strings.Repeat(" ", 2000) + "y: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			// errWorkflow is the real check: the parser refuses the file. Its
			// cost stays linear by TestWorkflowParseIsLinear, not by a flat
			// wall-clock limit, which flaked under the race detector (#114).
			if fs, err := workflow(src); err != errWorkflow || fs != nil {
				t.Errorf("= %v, %v; want errWorkflow", rulesOf(fs), err)
			}
		})
	}
	if _, err := workflow(ok); err != nil {
		t.Fatalf("the plain workflow does not parse: %v", err)
	}
	// Aliases that expand past a limit fail with the budget error, by
	// name, not with any parse error.
	for name, src := range map[string]string{
		"alias bomb":             bomb,
		"alias past the depth":   deepAlias,
		"long text aliased":      longTextBomb(1000, 500),
		"long text, few aliases": longTextBomb(10, 1),
	} {
		t.Run(name, func(t *testing.T) {
			// The node budget caps the expansion (errBudget), which bounds the
			// work structurally; a wall-clock limit adds only flake (#114).
			if fs, err := workflow(src); err != errBudget || fs != nil {
				t.Errorf("= %v, %v; want errBudget", rulesOf(fs), err)
			}
		})
	}
}

// longTextBomb is one anchored run text of 900 KB, a step list of 1000
// aliases to it, and 500 jobs aliasing the list: under a million nodes,
// but hours of checks if each alias were read again.
//
// With few aliases it stays far under the node limit, so only the byte
// limit can refuse it.
func longTextBomb(steps, jobs int) string {
	var b strings.Builder
	b.WriteString("on: issues\npermissions: {}\njobs:\n  j0:\n    runs-on: x\n    steps: &s\n")
	b.WriteString("      - run: &r \"" + strings.Repeat("echo fake; ", 900_000/11) + "echo ${{ github.event.issue.title }}\"\n")
	for i := 1; i < steps; i++ {
		b.WriteString("      - run: *r\n")
	}
	for i := 1; i < jobs; i++ {
		b.WriteString("  j" + strconv.Itoa(i) + ": {runs-on: x, steps: *s}\n")
	}
	return b.String()
}

// Within the limits, an aliased step is checked in every job that uses it,
// each check runs once per node, and the findings of a file are capped.
func TestWorkflowChecksRunOncePerNode(t *testing.T) {
	calls := 0
	m := newMemo()
	n := &ynode{kind: yScalar, value: "fake"}
	for i := 0; i < 3; i++ {
		m.of(n, memoInjectable, func(string) bool { calls++; return true })
	}
	if calls != 1 {
		t.Errorf("the check ran %d times on one node, want 1", calls)
	}
	var b strings.Builder
	b.WriteString("on: issues\npermissions: {}\njobs:\n  j0:\n    runs-on: x\n    steps: &s\n")
	b.WriteString("      - run: echo ${{ github.event.issue.title }}\n")
	for i := 1; i < 1500; i++ {
		b.WriteString("  j" + strconv.Itoa(i) + ": {runs-on: x, steps: *s}\n")
	}
	fs, capped, err := checkWorkflow(context.Background(), []byte(b.String()), ".github/workflows/ci.yml")
	if err != nil || len(fs) != maxFindingsPerFile || capped != 500 {
		t.Errorf("= %d findings, %d capped, %v; want %d and 500", len(fs), capped, err, maxFindingsPerFile)
	}
}

// A canceled run stops the checks.
func TestWorkflowChecksStopOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src := wf("push", "      - run: true\n")
	if fs, _, err := checkWorkflow(ctx, []byte(src), ".github/workflows/ci.yml"); err != context.Canceled || fs != nil {
		t.Errorf("workflow = %v, %v; want canceled", fs, err)
	}
	if fs, _, err := checkDockerfile(ctx, []byte("FROM a:1\n"), "Dockerfile"); err != context.Canceled || fs != nil {
		t.Errorf("Dockerfile = %v, %v; want canceled", fs, err)
	}
}

// Anchors and aliases GitHub reads are followed, so a step shared by an
// alias is checked in every job that uses it.
func TestWorkflowAnchorsAreFollowed(t *testing.T) {
	src := "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: &s\n      - run: echo ${{ github.event.issue.title }}\n  b:\n    runs-on: x\n    steps: *s\n"
	fs, err := workflow(src)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs {
		if f.Rule == ruleScriptInjection {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d injection findings, want 2 (one per job)", n)
	}
}

// Parsing a workflow takes a number of steps linear in the size of the file:
// four times the run text, or four times the sequence items, is about four
// times the steps, not sixteen. The byte scan (tooDeep) and the node walk
// (convert) are counted, so the ratio is an exact integer on every platform,
// in place of a wall-clock limit whose base fell below the Windows timer and
// gave a meaningless ratio (#114). "Deep brackets" is not here: tooDeep
// rejects it after maxDepth brackets, so its work is constant in the size, not
// linear; its behaviour is pinned in TestOddWorkflowsFail.
func TestWorkflowParseIsLinear(t *testing.T) {
	run := func(s string) { workflow(s) }
	t.Run("long scalar", func(t *testing.T) {
		linearSteps(t, 40_000, func(n int) string {
			return wf("issues", "      - run: "+strings.Repeat("echo fake; ", n)+"echo ${{ github.event.issue.body }}\n")
		}, run)
	})
	t.Run("wide sequence", func(t *testing.T) {
		linearSteps(t, 100_000, func(n int) string {
			return "on: push\njobs: {}\nx: [" + strings.Repeat("0,", n) + "0]\n"
		}, run)
	})
}

// A long scalar inside the size limit is read, and checked.
func TestWorkflowLongScalar(t *testing.T) {
	long := strings.Repeat("echo fake; ", 80_000)
	src := wf("issues", "      - run: "+long+"echo ${{ github.event.issue.body }}\n")
	// The finding proves the long scalar is read and checked; that this stays
	// linear is TestWorkflowParseIsLinear's "long scalar" case (#114).
	if fs, err := workflow(src); err != nil || !hasRule(fs, ruleScriptInjection) {
		t.Errorf("= %v, %v", rulesOf(fs), err)
	}
}

// The title names the action, cleaned; nothing else of the file.
func TestWorkflowTitleIsCleaned(t *testing.T) {
	src := wf("push", "      - uses: \"fake-org/\\x1b[31mfake\\u202e-action@v1\"\n")
	fs, err := workflow(src)
	if err != nil || len(fs) != 1 {
		t.Fatalf("= %v, %v", rulesOf(fs), err)
	}
	js, _ := json.Marshal(fs)
	if strings.Contains(fs[0].Title, "\x1b") || strings.Contains(fs[0].Title, "\u202e") || !strings.Contains(fs[0].Title, "fake-org/") {
		t.Errorf("title = %q (%s)", fs[0].Title, js)
	}
}

// Past the cap the most severe findings are kept.
func TestCapKeepsTheMostSevere(t *testing.T) {
	var b strings.Builder
	b.WriteString("on: issues\njobs:\n")
	for i := 0; i < 1200; i++ {
		b.WriteString("  j" + strconv.Itoa(i) + ": {runs-on: x, steps: [{run: 'true'}]}\n")
	}
	b.WriteString("  last: {runs-on: x, steps: [{run: 'echo ${{ github.event.issue.title }}'}]}\n")
	fs, capped, err := checkWorkflow(context.Background(), []byte(b.String()), ".github/workflows/ci.yml")
	if err != nil || len(fs) != maxFindingsPerFile || capped != 202 {
		t.Fatalf("= %d findings, %d capped, %v; want %d and 202", len(fs), capped, err, maxFindingsPerFile)
	}
	if !hasRule(fs, ruleScriptInjection) {
		t.Error("the high finding past the cap was dropped for a medium one")
	}
}

// A finding reached through an alias has the line where the alias is
// used, not the anchor's.
func TestAliasFindingsHaveTheLineOfUse(t *testing.T) {
	src := "on: issues\npermissions: {}\njobs:\n" +
		"  a:\n    runs-on: x\n    steps: &s\n      - run: &r echo ${{ github.event.issue.title }}\n" +
		"  b:\n    runs-on: x\n    steps:\n      - run: *r\n" +
		"  c:\n    runs-on: x\n    steps: *s\n"
	fs, err := workflow(src)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range fs {
		if f.Rule == ruleScriptInjection {
			for _, l := range f.Locations {
				lines = append(lines, l.Line)
			}
		}
	}
	slices.Sort(lines)
	want := []int{lineWith(t, src, "run: &r"), lineWith(t, src, "run: *r"), lineWith(t, src, "steps: *s")}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v: the anchor, and each place an alias is used", lines, want)
	}
}

// lineWith is the 1-based line of src that holds s; there must be one.
func lineWith(t *testing.T, src, s string) int {
	t.Helper()
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, s) {
			return i + 1
		}
	}
	t.Fatalf("no line holds %q", s)
	return 0
}

// Many env keys and many steps: the work grows with the file, not with
// keys times steps. The memo counts bytes of script read and env lookups.
func TestEnvTaintWorkIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("on: issues\npermissions: {}\nenv:\n")
	for i := 0; i < maxEnvKeys; i++ {
		b.WriteString("  K" + strconv.Itoa(i) + ": ${{ github.event.issue.title }}\n")
	}
	b.WriteString("jobs:\n  a:\n    runs-on: x\n    env: {J: '${{ env.K1 }}'}\n    steps:\n")
	for i := 0; i < 3000; i++ {
		b.WriteString("      - env: {S" + strconv.Itoa(i) + ": fixed}\n        run: echo ${{ env.K0 }} ${{ env.J }}\n")
	}
	src := b.String()
	w, err := runWorkflow(context.Background(), []byte(src), ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(w.c.out) + w.c.capped; n != 3000 {
		t.Errorf("%d findings, want one per step", n)
	}
	if w.m.ops > 2*len(src) {
		t.Errorf("%d operations for a file of %d bytes; want at most twice its size", w.m.ops, len(src))
	}
	// One key more than the cap fails with the budget error.
	over := strings.Replace(src, "jobs:\n", "  KX: x\njobs:\n", 1)
	if _, err := workflow(over); err != errBudget {
		t.Errorf("%d env keys = %v, want errBudget", maxEnvKeys+1, err)
	}
}

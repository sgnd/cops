package config

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// The checks on one scalar node, remembered per node: an alias makes one
// node appear in many places, and no check runs twice on the same node
// with the same tainted env names.
const (
	memoUnpinned = iota
	memoInjectable
	memoFetchesHead
	memoHeadRef
)

type memoKey struct {
	n     *ynode
	check int
	env   int // the id of the env scope the check saw; 0 for none
}

// memo remembers the answers of the checks, and counts the work they do
// (bytes of script read and env lookups), so a test can bound it.
type memo struct {
	answers map[memoKey]bool
	scopes  int // env scopes made; the next scope's id
	ops     int
}

func newMemo() *memo { return &memo{answers: map[memoKey]bool{}} }

// of runs check on the text of the scalar n once, and returns its answer
// from then on.
func (m *memo) of(n *ynode, check int, f func(string) bool) bool {
	k := memoKey{n, check, 0}
	if v, ok := m.answers[k]; ok {
		return v
	}
	m.ops += len(n.value)
	v := f(n.value)
	m.answers[k] = v
	return v
}

// injectable is injectable for n under the env scope sc, run once per
// node and scope.
func (m *memo) injectable(n *ynode, sc *scope) bool {
	id := 0
	if sc != nil {
		id = sc.id
	}
	k := memoKey{n, memoInjectable, id}
	if v, ok := m.answers[k]; ok {
		return v
	}
	m.ops += len(n.value)
	v := injectable(n.value, sc, &m.ops)
	m.answers[k] = v
	return v
}

// maxEnvKeys is the most keys one env: mapping may have; more fails the
// file with the budget error.
const maxEnvKeys = 1000

// scope is the env of the workflow, a job or a step: the names it sets
// from event text, and the names it sets to anything else. A scope points
// to the one around it and is never copied, so a lookup costs at most
// three steps whatever the number of names. Each scope has an id, given
// once when it is made, for the memo.
//
// Case: expressions read context properties without regard to case, so
// ${{ env.t }} reaches a name set as T; taint is looked up by the lowered
// name. Whether a key of another case replaces T for the expression is not
// documented, so only a key of the exact case clears it: a step that sets
// t: fixed leaves a job's tainted T tainted.
type scope struct {
	outer   *scope
	id      int
	tainted map[string][]string // lowered name -> the exact keys set from event text
	clears  map[string]bool     // exact keys set to something else
}

// isTainted says whether the lowered name n is tainted in sc: some scope
// sets a key of that name from event text, and no scope inside it sets
// that exact key again to something else.
func (sc *scope) isTainted(n string, ops *int) bool {
	for s := sc; s != nil; s = s.outer {
		*ops++
		for _, key := range s.tainted[n] {
			cleared := false
			for in := sc; in != s; in = in.outer {
				*ops++
				if in.clears[key] {
					cleared = true
					break
				}
			}
			if !cleared {
				return true
			}
		}
	}
	return false
}

// newScope makes the scope of an env: mapping inside outer. Without an env,
// or with one that is not a mapping (an expression, whose names are not
// known), it is outer itself, so steps without env share their job's memo
// answers.
func (m *memo) newScope(node *ynode, outer *scope) (*scope, error) {
	if node == nil || node.kind != yMapping {
		return outer, nil
	}
	if len(node.keys) > maxEnvKeys {
		return nil, errBudget
	}
	m.scopes++
	sc := &scope{outer: outer, id: m.scopes, tainted: map[string][]string{}, clears: map[string]bool{}}
	for i, k := range node.keys {
		v, ok := node.vals[i].str()
		m.ops += len(v)
		if ok && injectable(v, outer, &m.ops) {
			n := strings.ToLower(k)
			sc.tainted[n] = append(sc.tainted[n], k)
		} else {
			sc.clears[k] = true
		}
	}
	return sc, nil
}

// at is the line to report: where an alias on the way was used, else
// line.
func at(use, line int) int {
	if use > 0 {
		return use
	}
	return line
}

// checkWorkflow parses one workflow file and runs its checks. It stops
// when ctx is done.
func checkWorkflow(ctx context.Context, src []byte, file string) ([]finding.Finding, int, error) {
	w, err := runWorkflow(ctx, src, file)
	if err != nil {
		return nil, 0, err
	}
	return w.c.out, w.c.capped, nil
}

// runWorkflow is checkWorkflow, returning the state of the checks.
func runWorkflow(ctx context.Context, src []byte, file string) (*wfCheck, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	if root.kind != yMapping {
		return nil, errWorkflow
	}
	jobs := root.get("jobs")
	if jobs == nil || jobs.kind != yMapping {
		return nil, errWorkflow
	}
	events, err := workflowEvents(root.get("on"))
	if err != nil {
		return nil, err
	}
	w := &wfCheck{
		c: &collector{file: file}, m: newMemo(), topPerms: root.get("permissions"),
		onPR:     events["pull_request"] || events["pull_request_target"],
		prTarget: events["pull_request_target"],
	}
	if w.env, err = w.m.newScope(root.get("env"), nil); err != nil {
		return nil, err
	}
	if writeAll(w.topPerms) {
		line, _ := root.keyLine("permissions")
		if err := w.c.add(ruleDefaultPerms, line, "", "workflow\x00write-all"); err != nil {
			return nil, err
		}
	}
	for i, jobID := range jobs.keys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		job := jobs.vals[i]
		if !jobIDRe.MatchString(jobID) || job.kind != yMapping {
			return nil, errWorkflow
		}
		use := 0
		if jobs.valias[i] {
			use = jobs.klines[i]
		}
		if err := w.job(ctx, jobID, jobs.klines[i], use, job); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// wfCheck is the state of the checks of one workflow file.
type wfCheck struct {
	c        *collector
	m        *memo
	topPerms *ynode
	onPR     bool
	prTarget bool
	env      *scope // the workflow's env
}

// job runs the checks of one job. use is the line where an alias on the
// way to it was used, or 0.
func (w *wfCheck) job(ctx context.Context, jobID string, jobLine, use int, job *ynode) error {
	c, m := w.c, w.m
	line := func(key string) int {
		l, _ := job.keyLine(key)
		return at(use, l)
	}
	perms := job.get("permissions")
	switch {
	case writeAll(perms):
		if err := c.add(ruleDefaultPerms, line("permissions"), "", "job\x00"+jobID+"\x00write-all"); err != nil {
			return err
		}
	case perms == nil && w.topPerms == nil:
		if err := c.add(ruleDefaultPerms, jobLine, jobID, "job\x00"+jobID+"\x00default"); err != nil {
			return err
		}
	}
	// A job that calls a reusable workflow.
	if u := job.get("uses"); u != nil {
		s, ok := u.str()
		if !ok {
			return errWorkflow
		}
		if m.of(u, memoUnpinned, unpinned) {
			if err := c.add(ruleUnpinnedAction, line("uses"), actionName(s), "job\x00"+jobID+"\x00"+s); err != nil {
				return err
			}
		}
		if sec := job.get("secrets"); sec != nil {
			if v, ok := sec.str(); ok && strings.TrimSpace(v) == "inherit" {
				if err := c.add(ruleSecretsInherit, line("secrets"), jobID, jobID); err != nil {
					return err
				}
			}
		}
	}
	if w.onPR && selfHosted(job.get("runs-on"), 0) {
		if err := c.add(ruleSelfHostedOnPR, line("runs-on"), jobID, jobID); err != nil {
			return err
		}
	}
	steps := job.get("steps")
	if steps == nil {
		return nil
	}
	if steps.kind != ySequence {
		return errWorkflow
	}
	if l, aliased := job.keyLine("steps"); aliased && use == 0 {
		use = l
	}
	jobEnv, err := w.m.newScope(job.get("env"), w.env)
	if err != nil {
		return err
	}
	for k, step := range steps.items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if step.kind != yMapping {
			return errWorkflow
		}
		stepUse := use
		if steps.ialias[k] && stepUse == 0 {
			stepUse = steps.ilines[k]
		}
		if err := w.step(jobID, k, stepUse, step, jobEnv); err != nil {
			return err
		}
	}
	return nil
}

// step runs the checks of step k of a job.
func (w *wfCheck) step(jobID string, k, use int, step *ynode, jobEnv *scope) error {
	c, m := w.c, w.m
	line := func(n *ynode, key string) int {
		l, _ := n.keyLine(key)
		return at(use, l)
	}
	where := "step\x00" + jobID + "\x00" + strconv.Itoa(k)
	env, err := m.newScope(step.get("env"), jobEnv)
	if err != nil {
		return err
	}
	uses := ""
	if u := step.get("uses"); u != nil {
		s, ok := u.str()
		if !ok {
			return errWorkflow
		}
		uses = s
		if m.of(u, memoUnpinned, unpinned) {
			if err := c.add(ruleUnpinnedAction, line(step, "uses"), actionName(s), where+"\x00"+s); err != nil {
				return err
			}
		}
	}
	with := step.get("with")
	if with != nil && with.kind != yMapping {
		return errWorkflow
	}
	if r := step.get("run"); r != nil {
		if _, ok := r.str(); !ok {
			return errWorkflow
		}
		if m.injectable(r, env) {
			if err := c.add(ruleScriptInjection, line(step, "run"), "", where+"\x00run"); err != nil {
				return err
			}
		}
		if w.prTarget && m.of(r, memoFetchesHead, fetchesHead) {
			if err := c.add(rulePRTargetCheckout, line(step, "run"), "", where+"\x00run"); err != nil {
				return err
			}
		}
	}
	if actionIs(uses, "actions/github-script") {
		if sc := with.get("script"); sc != nil {
			if _, ok := sc.str(); !ok {
				return errWorkflow
			}
			if m.injectable(sc, env) {
				if err := c.add(ruleScriptInjection, line(with, "script"), "", where+"\x00script"); err != nil {
					return err
				}
			}
		}
	}
	if w.prTarget && actionIs(uses, "actions/checkout") {
		for _, key := range []string{"ref", "repository"} {
			v := with.get(key)
			if v == nil {
				continue
			}
			if _, ok := v.str(); !ok {
				return errWorkflow
			}
			if m.of(v, memoHeadRef, headRef) {
				if err := c.add(rulePRTargetCheckout, line(with, key), "", where+"\x00checkout"); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// jobIDRe is the shape GitHub gives a job id.
var jobIDRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,99}$`)

// workflowEvents returns the events of the on: key, which may be one
// name, a list of names or a mapping by name.
func workflowEvents(on *ynode) (map[string]bool, error) {
	ev := map[string]bool{}
	if on == nil {
		return nil, errWorkflow
	}
	switch on.kind {
	case yScalar:
		ev[on.value] = true
	case ySequence:
		for _, it := range on.items {
			s, ok := it.str()
			if !ok {
				return nil, errWorkflow
			}
			ev[s] = true
		}
	case yMapping:
		for _, k := range on.keys {
			ev[k] = true
		}
	}
	return ev, nil
}

// writeAll says whether a permissions value is write-all.
func writeAll(p *ynode) bool {
	s, ok := p.str()
	return ok && strings.TrimSpace(s) == "write-all"
}

// selfHosted says whether runs-on names a self-hosted runner: the label
// self-hosted, in any case, in a string, a list, or the labels of a
// mapping.
func selfHosted(r *ynode, depth int) bool {
	if r == nil || depth > 2 {
		return false
	}
	switch r.kind {
	case yScalar:
		return strings.EqualFold(strings.TrimSpace(r.value), "self-hosted")
	case ySequence:
		for _, it := range r.items {
			if selfHosted(it, depth+1) {
				return true
			}
		}
	case yMapping:
		return selfHosted(r.get("labels"), depth+1)
	}
	return false
}

// sha40Re is a full commit SHA.
var sha40Re = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// unpinned says whether a uses: value is a remote action or reusable
// workflow outside the actions and github organisations whose ref is not
// a full commit SHA. Local (./) and docker:// uses are not.
func unpinned(uses string) bool {
	u := strings.TrimSpace(uses)
	if strings.HasPrefix(u, "./") || strings.HasPrefix(u, "docker://") {
		return false
	}
	name, ref, ok := strings.Cut(u, "@")
	owner, _, _ := strings.Cut(name, "/")
	switch strings.ToLower(owner) {
	case "actions", "github":
		return false
	}
	return !ok || !sha40Re.MatchString(ref)
}

// actionName is the owner/repo of a uses: value, for a title; safeName
// cleans it.
func actionName(uses string) string {
	name, _, _ := strings.Cut(strings.TrimSpace(uses), "@")
	return name
}

// actionIs says whether uses calls the action name, at any ref.
func actionIs(uses, name string) bool {
	n, _, _ := strings.Cut(strings.TrimSpace(uses), "@")
	return strings.EqualFold(n, name)
}

// taintedRe is event text an outsider writes: a title, a body, a commit
// message, a label, an author's name or e-mail, a page name, a branch
// name or a head ref, and toJSON of an event object. It runs on the text
// of an expression lowered, without blanks, and with index syntax made
// dots (see exprText).
var taintedRe = regexp.MustCompile(`github\.head_ref\b|` +
	`github\.event\.[a-z0-9_.*\[\]-]*\b(?:title|body|message|label|page_name|email|head_ref|head_branch|default_branch)\b|` +
	`github\.event\.[a-z0-9_.*\[\]-]*\b(?:head\.ref|head\.label|head\.repo\.(?:name|full_name|description|homepage)|(?:author|committer|pusher)\.name)\b|` +
	`tojson\(github\.event[a-z0-9_.*-]*\)|tojson\(github\)`)

// indexRe is index syntax with a quoted name: ['issue'] or ["issue"].
var indexRe = regexp.MustCompile(`\[(?:'([^'\]]*)'|"([^"\]]*)")\]`)

// exprText returns the text of every expression of script: from each
// "${{" to the "}}" that closes it, across lines, where a "}}" inside a
// quoted string of the expression does not close it. An expression that
// never closes runs to the end of the script. The text is compacted and
// index syntax is made dots: github['event']['issue'] is
// github.event.issue.
func exprText(script string) []string {
	var out []string
	rest := script
	for {
		i := strings.Index(rest, "${{")
		if i < 0 {
			return out
		}
		rest = rest[i+3:]
		end, next := exprEnd(rest)
		out = append(out, indexRe.ReplaceAllString(compact(rest[:end]), ".$1$2"))
		rest = rest[next:]
	}
}

// exprEnd returns where the expression at the start of s ends, and where
// the text after its "}}" starts. Strings of the expression language are
// in single quotes; a doubled quote inside one is a quote, which the
// toggle handles as it closes and opens again.
func exprEnd(s string) (end, next int) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\'':
			quoted = !quoted
		case !quoted && s[i] == '}' && i+1 < len(s) && s[i+1] == '}':
			return i, i + 2
		}
	}
	return len(s), len(s)
}

// envRefRe is a reference to an env value in a compacted expression,
// after index syntax was made dots.
var envRefRe = regexp.MustCompile(`(?:^|[^a-z0-9_.])env\.([a-z0-9_-]+)`)

// injectable says whether a script has an expression of outsider text:
// event text itself, or an env name of sc set from it. ops counts the env
// lookups.
func injectable(script string, sc *scope, ops *int) bool {
	for _, e := range exprText(script) {
		if taintedRe.MatchString(e) {
			return true
		}
		for _, m := range envRefRe.FindAllStringSubmatch(e, -1) {
			if sc.isTainted(m[1], ops) {
				return true
			}
		}
	}
	return false
}

// headRefRe is a ref that points at a pull request's head.
var headRefRe = regexp.MustCompile(`github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|refs/pull/|github\.event\.number|github\.event\.pull_request\.number|merge_commit_sha`)

// headRef says whether a checkout's ref or repository is the head.
func headRef(s string) bool {
	return headRefRe.MatchString(strings.ReplaceAll(indexRe.ReplaceAllString(compact(s), ".$1$2"), "..", "."))
}

// fetchRe is a script that checks out or fetches a pull request's code.
var fetchRe = regexp.MustCompile(`\b(?:git\s+(?:fetch|checkout|pull|switch|clone)|gh\s+pr\s+checkout)\b`)

// fetchesHead says whether a run: script of a pull_request_target job
// checks out the pull request's head.
func fetchesHead(script string) bool {
	if strings.Contains(script, "gh pr checkout") {
		return true
	}
	return fetchRe.MatchString(script) && headRef(script)
}

// compact lowers s and drops its blanks, so `${{ github . head_ref }}`
// matches as one word.
func compact(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, strings.ToLower(s))
}

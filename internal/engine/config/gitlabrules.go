package config

import (
	"regexp"
	"strings"
)

// event is what starts a pipeline here: a push to a branch nobody protects,
// or a merge request from one.
type event struct {
	mr    bool // a merge request
	child bool // the pipeline is a child of one that this started
}

func (p *glPipeline) event(mr bool) event { return event{mr, p.child} }

// outcome is what a list of rules does with a job for an event.
type outcome int

const (
	falls   outcome = iota // no rule matched: the job does not run
	stops                  // a rule with when: never matched
	runs                   // a rule may start the job
	unknown                // it depends on something that is not here
)

type glWhen struct {
	n  *ynode
	on event
}

// anyBranch says whether job runs for a branch nobody protects. Where that
// cannot be told, it says false.
func (p *glPipeline) anyBranch(job string) bool {
	return p.started(job, p.event(false)) || p.started(job, p.event(true))
}

func (p *glPipeline) started(job string, on event) bool {
	if on.mr && !p.starts[1] || !on.mr && !p.starts[0] {
		return false
	}
	workflow := false
	for _, f := range p.files {
		if r := f.top.get("workflow").get("rules"); r != nil {
			if p.rules(glFound{n: r, f: f}, on) != runs {
				return false
			}
			workflow = true
			break
		}
	}
	rules := p.find(glKey{job, "rules", ""}, 0)
	only := p.find(glKey{job, "only", ""}, 0)
	except := p.find(glKey{job, "except", ""}, 0)
	if !rules.sure || !only.sure || !except.sure {
		return false
	}
	if rules.n != nil {
		return p.rules(rules, on) == runs
	}
	// A job that says nothing runs for branches and tags, and for merge
	// requests too when workflow:rules is there.
	if only.n == nil && !workflow && on.mr {
		return false
	}
	return (only.n == nil || p.names(job, "only", on) == runs) &&
		(except.n == nil || p.names(job, "except", on) == falls)
}

// rules walks a list of rules in order.
func (p *glPipeline) rules(at glFound, on event) outcome {
	at = p.resolve(at)
	if at.n == nil || at.n.kind != ySequence {
		return unknown
	}
	k := glWhen{at.n, on}
	if o, ok := p.when[k]; ok {
		return o
	}
	p.when[k] = unknown // what rules that name themselves get
	o := p.walk(at, on)
	p.when[k] = o
	return o
}

func (p *glPipeline) walk(at glFound, on event) outcome {
	for _, r := range at.n.items {
		if r.kind != yMapping {
			if o := p.rules(glFound{n: r, f: at.f}, on); o != falls {
				return o
			}
			continue
		}
		match := yes
		if cond := r.get("if"); cond != nil {
			text, ok := p.resolve(glFound{n: cond, f: at.f}).n.str()
			if !ok {
				return unknown
			}
			match = condition(text, on)
		}
		if match == yes && (r.get("changes") != nil || r.get("exists") != nil) {
			match = maybe
		}
		when, _ := r.get("when").str()
		switch {
		case match == no:
		case match == notKnown:
			return unknown
		case when != "never":
			return runs
		case match == yes:
			return stops
		}
	}
	return falls
}

// truth is the answer to a condition for some branch nobody protects.
type truth int

const (
	no truth = iota
	notKnown
	maybe // for some pushes
	yes   // for every push
)

// condition reads the if of a rule. One with brackets around a part is not
// taken apart.
func condition(text string, on event) truth {
	if len(splitOutside(text, "(")) > 1 {
		return notKnown
	}
	any := no
	for _, or := range splitOutside(text, "||") {
		all := yes
		for _, atom := range splitOutside(or, "&&") {
			all = min(all, compare(strings.TrimSpace(atom), on))
		}
		any = max(any, all)
	}
	return any
}

// splitOutside splits s at sep outside quotes and patterns.
func splitOutside(s, sep string) []string {
	var (
		out   []string
		start int
		quote byte
	)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '/':
			quote = c
		case strings.HasPrefix(s[i:], sep):
			out = append(out, s[start:i])
			i += len(sep) - 1
			start = i + 1
		}
	}
	return append(out, s[start:])
}

var (
	compareRe = regexp.MustCompile(`^(?s)(\$\w+|\$\{\w+\}|"[^"]*"|'[^']*'|null)\s*(?:(==|!=|=~|!~)\s*(.+))?$`)
	varOnlyRe = regexp.MustCompile(`^\$\{?(\w+)\}?$`)
	// allRe is a pattern every name matches.
	allRe = regexp.MustCompile(`^/\^?(?:\.[*+]?)?\$?/i?$`)
)

// compare reads one comparison, or one variable alone.
func compare(s string, on event) truth {
	m := compareRe.FindStringSubmatch(s)
	if m == nil {
		return notKnown
	}
	left, op, right := m[1], m[2], strings.TrimSpace(m[3])
	if v := varOnlyRe.FindStringSubmatch(right); v != nil && (!strings.HasPrefix(left, "$") || left == "$CI_DEFAULT_BRANCH" || left == "${CI_DEFAULT_BRANCH}") {
		left, right = right, left
	}
	v := varOnlyRe.FindStringSubmatch(left)
	if v == nil || !strings.HasPrefix(v[1], "CI_") && v[1] != "GITLAB_CI" {
		return notKnown // a variable of their own
	}
	value := strings.Trim(right, `"'`)
	set := op == "" || op == "!=" && (right == "null" || value == "")
	unset := op == "==" && (right == "null" || value == "")
	same := op == "==" || op == "=~"
	isTrue := func(b truth) truth { // b for the variable being set
		if unset {
			return yes - b
		}
		return b
	}
	switch name := v[1]; {
	case name == "CI_COMMIT_TAG":
		if set || same && !unset {
			return no
		}
		return yes
	case name == "CI_COMMIT_REF_PROTECTED":
		if set {
			return yes
		}
		if (value == "true") == same {
			return no
		}
		return yes
	case name == "CI_COMMIT_BRANCH" && on.mr:
		// Not set in a merge request pipeline.
		if set || same && !unset {
			return no
		}
		return yes
	case name == "CI_COMMIT_BRANCH", name == "CI_COMMIT_REF_NAME", name == "CI_COMMIT_REF_SLUG",
		name == "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME" && on.mr:
		if set || unset {
			return isTrue(yes)
		}
		if same && !(op == "=~" && allRe.MatchString(right)) {
			return no
		}
		return yes
	case name == "CI_PIPELINE_SOURCE":
		if set || unset {
			return isTrue(yes)
		}
		if on.child && (op == "==" || op == "!=") {
			if (value == "parent_pipeline") == (op == "==") {
				return yes
			}
			return no
		}
		mr := value == "merge_request_event"
		switch {
		case op == "=~" || op == "!~":
			return maybe
		case mr == on.mr && (mr || value == "push"):
			if op == "==" && mr {
				return yes
			}
			if op == "!=" && mr {
				return no
			}
			return maybe // a branch pipeline can be started in other ways
		case on.mr || mr:
			if op == "==" {
				return no
			}
			return yes
		}
		return maybe
	case strings.HasPrefix(name, "CI_MERGE_REQUEST_"):
		if !on.mr {
			if set || same && !unset {
				return no
			}
			return yes
		}
		if set || unset {
			return isTrue(yes)
		}
	}
	return maybe
}

// names reads only or except: runs when it names a branch nobody protects,
// or merge requests for that event, falls when it does not.
func (p *glPipeline) names(job, key string, on event) outcome {
	at := p.resolve(p.find(glKey{job, key, ""}, 0)).n
	if at == nil {
		return unknown
	}
	refs := at
	if at.kind == yMapping {
		if v, _ := p.sub(glKey{job, key, "variables"}); v != nil {
			return unknown
		}
		refs, _ = p.sub(glKey{job, key, "refs"})
		if refs == nil {
			// only:changes keeps the default refs; except:changes leaves
			// out some pushes and not all.
			if key == "only" && !on.mr {
				return runs
			}
			return falls
		}
		if refs = p.resolve(glFound{n: refs}).n; refs == nil {
			return unknown
		}
	}
	items := []*ynode{refs}
	if refs.kind == ySequence {
		items = refs.items
	}
	for _, it := range items {
		s, ok := p.resolve(glFound{n: it}).n.str()
		if !ok {
			return unknown
		}
		s, _, _ = strings.Cut(s, "@") // branch@group/project
		hit := false
		switch {
		case s == "merge_requests":
			hit = on.mr
		case on.mr:
		case s == "branches", allRe.MatchString(s):
			hit = true
		case glSources[s]:
			hit = key == "only" // except leaves the other ways
		}
		if hit {
			return runs
		}
	}
	return falls
}

// glSources are the words of only and except for how a pipeline on a branch
// was started.
var glSources = map[string]bool{
	"api": true, "chat": true, "external": true, "pipelines": true, "pushes": true, "schedules": true, "triggers": true, "web": true,
}

package config

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

// glCheck runs the checks on one file. A node that aliases or merge keys
// put in several places is checked once, at the line it is written on.
type glCheck struct {
	*glFile
	seen map[*ynode]bool
}

// first says whether n is seen for the first time.
func (k *glCheck) first(n *ynode) bool {
	if n == nil || k.seen[n] {
		return false
	}
	k.seen[n] = true
	return true
}

// check runs the checks that need only this file. Hidden jobs are checked
// too: they are what other jobs are made of.
func (f *glFile) check(ctx context.Context) error {
	k := &glCheck{f, map[*ynode]bool{}}
	incs, err := glIncludes(f.top.get("include"))
	if err != nil {
		return err
	}
	if err := k.includes(incs); err != nil {
		return err
	}
	// The old place of these keys is the top of the file.
	if err := k.job("", f.top); err != nil {
		return err
	}
	for i, name := range f.top.keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		v := f.top.vals[i]
		if name != "default" && glReserved[name] || v.kind != yMapping {
			continue
		}
		if err := k.job(name, v); err != nil {
			return err
		}
		incs, err := glIncludes(v.get("trigger").get("include"))
		if err != nil {
			return err
		}
		if err := k.includes(incs); err != nil {
			return err
		}
	}
	return nil
}

func (k *glCheck) includes(incs []glInclude) error {
	for _, inc := range incs {
		var err error
		switch {
		case inc.remote != "" && !inc.checked:
			err = k.c.add(ruleGLRemoteInclude, inc.line, "", inc.remote)
		case inc.other != "":
			err = k.c.add(ruleGLOtherProject, inc.line, inc.other, inc.other)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// job checks the keys of a job, of default, or of the top of the file.
func (k *glCheck) job(name string, job *ynode) error {
	if err := k.image(job.get("image"), false); err != nil {
		return err
	}
	if s := job.get("services"); s != nil && s.kind == ySequence {
		for _, it := range s.items {
			if err := k.image(it, true); err != nil {
				return err
			}
		}
	}
	if err := k.variables(job.get("variables")); err != nil {
		return err
	}
	if r := job.get("rules"); r != nil && r.kind == ySequence {
		for _, it := range r.items {
			if err := k.variables(it.get("variables")); err != nil {
				return err
			}
		}
	}
	for _, key := range []string{"before_script", "script", "after_script"} {
		if err := k.script(job.get(key), name+"\x00"+key, 0); err != nil {
			return err
		}
	}
	return nil
}

// dindRe is the image of a Docker daemon, from any registry.
var dindRe = regexp.MustCompile(`(?:^|/)docker:(?:[A-Za-z0-9._-]*-)?dind(?:-[A-Za-z0-9._-]*)?(?:@|$)`)

// image checks an image or a service.
func (k *glCheck) image(n *ynode, service bool) error {
	if n != nil && n.kind == yMapping {
		n = n.get("name")
	}
	ref, ok := n.str()
	if !ok || ref == "" || !k.first(n) {
		return nil
	}
	full, known := expand(ref, k.vars)
	if !known {
		full = ref
	}
	if service && dindRe.MatchString(full) {
		if err := k.c.add(ruleGLDind, n.line, full, full); err != nil {
			return err
		}
	}
	name, digest, _ := strings.Cut(full, "@")
	tag := imageTag(name)
	switch {
	case digest != "":
	case tag == "latest", known && tag == "":
		return k.c.add(ruleGLUnpinnedImage, n.line, full, full)
	case known:
		return k.c.add(ruleGLImageNoDigest, n.line, full, full)
	}
	return nil
}

// glVars are the variables that have a fixed value.
func glVars(n *ynode) map[string]string {
	out := map[string]string{}
	if n == nil || n.kind != yMapping {
		return out
	}
	for i, name := range n.keys {
		if v, ok := glValue(n.vals[i]).str(); ok && !strings.Contains(v, "$") {
			out[name] = v
		}
	}
	return out
}

// glValue is the value of a variable, which may stand beside a description.
func glValue(n *ynode) *ynode {
	if n != nil && n.kind == yMapping {
		return n.get("value")
	}
	return n
}

// plainRe is a value that is no secret whatever the name says: a number, a
// switch or nothing.
var plainRe = regexp.MustCompile(`(?i)^(?:[0-9]*|true|false|yes|no|on|off|null|none)$`)

// nameRe is words joined by dashes. In a variable called SECRET_SOMETHING
// that is the name of a secret in a cluster or a vault.
var nameRe = regexp.MustCompile(`^[a-z]+(?:[-_./][a-z]+)+$`)

// variables checks the names and values of a variables mapping. A value
// never goes into a finding.
func (k *glCheck) variables(n *ynode) error {
	if n == nil || n.kind != yMapping {
		return nil
	}
	for i, name := range n.keys {
		v := glValue(n.vals[i])
		s, ok := v.str()
		if !ok || !k.first(v) {
			continue
		}
		var err error
		switch s = strings.TrimSpace(s); {
		case name == "CI_DEBUG_TRACE" && strings.EqualFold(s, "true"):
			err = k.c.add(ruleGLDebugTrace, v.line, "", "CI_DEBUG_TRACE")
		case strings.Contains(s, "docker.sock"):
			err = k.c.add(ruleGLDockerSocket, v.line, name, "variable\x00"+name)
		case secretName(name) && !notSecret(name) && !strings.Contains(s, "$") && !plainRe.MatchString(s) &&
			!(strings.HasPrefix(name, "SECRET_") && nameRe.MatchString(s)):
			err = k.c.add(ruleGLPlainSecret, v.line, name, name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// notSecret says whether a name with a secret's word in it is about the
// secret and not the secret itself.
func notSecret(name string) bool {
	n := strings.ToUpper(name)
	for _, s := range []string{"_URL", "_URI", "_NAME", "_ID", "_KEY_ID", "_TTL", "_EXPIRY", "_LENGTH", "_TYPE", "_USER", "_USERNAME", "_HEADER", "_ENDPOINT"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// The shapes of a script line that gives away the runner.
var (
	privilegedRe = regexp.MustCompile(`\b(?:docker|podman|nerdctl)\b[^\n;|&]*\s--privileged(?:\s|=true|$)`)
	socketRe     = regexp.MustCompile(`docker\.sock\b`)
)

// script checks a script: a string, or a list whose items may be lists. A
// !reference in it is checked where its target is written.
func (k *glCheck) script(n *ynode, where string, depth int) error {
	if n == nil || depth > glMaxRefs {
		return nil
	}
	if n.kind == ySequence {
		for i, it := range n.items {
			if err := k.script(it, where+"\x00"+strconv.Itoa(i), depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	s, ok := n.str()
	if !ok || !k.first(n) {
		return nil
	}
	s = strings.ReplaceAll(s, "\\\n", " ")
	for _, t := range []struct {
		rule string
		hit  bool
	}{
		{ruleGLPipeToShell, pipeToShell(s)},
		{ruleGLPrivileged, privilegedRe.MatchString(s)},
		{ruleGLDockerSocket, socketRe.MatchString(s)},
	} {
		if t.hit {
			if err := k.c.add(t.rule, n.line, "", where); err != nil {
				return err
			}
		}
	}
	names, all := printed(s)
	for _, name := range names {
		if err := k.c.add(ruleGLPrintsSecret, n.line, name, where+"\x00"+name); err != nil {
			return err
		}
	}
	if all {
		return k.c.add(ruleGLPrintsAll, n.line, "", where)
	}
	return nil
}

// command is one simple command of a script, with the text in single
// quotes taken out, since a shell leaves it as it is.
type command struct {
	text  string
	piped bool // its output goes into another command
	toLog bool // its output is not sent to a file
}

// commands splits a script at newlines, ;, &, | and the like outside quotes.
// It is no shell: a here-document is read as commands.
func commands(s string) []command {
	var (
		out   []command
		b     strings.Builder
		quote byte
	)
	toLog := true
	end := func(piped bool) {
		if t := strings.TrimSpace(b.String()); t != "" {
			out = append(out, command{t, piped, toLog})
		}
		b.Reset()
		toLog = true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && quote != '\'' && i+1 < len(s):
			i++ // the next character stands for itself
			if s[i] != '$' {
				b.WriteByte(s[i])
			}
		case quote == '\'' && c != '\'':
			// text
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote != 0:
			b.WriteByte(c)
		case c == '|' && i+1 < len(s) && s[i+1] == '|', c == '&' && i+1 < len(s) && s[i+1] == '&':
			i++
			end(false)
		case c == '|':
			end(true)
		case c == '>':
			rest := strings.TrimLeft(s[i+1:], "> ")
			if !strings.HasPrefix(rest, "&") && !strings.HasPrefix(rest, "/dev/std") && !strings.HasSuffix(b.String(), "2") {
				toLog = false
			}
			b.WriteByte(c)
		case c == '&' && strings.HasSuffix(b.String(), ">"):
			b.WriteByte(c)
		case c == '&' && i+1 < len(s) && s[i+1] == '>':
			toLog = false
			i++
		case c == '\n', c == ';', c == '&':
			end(false)
		default:
			b.WriteByte(c)
		}
	}
	end(false)
	return out
}

var (
	// leadRe is what may stand before a command on its line.
	leadRe = regexp.MustCompile(`^(?:(?:then|do|else|if|while|!|\{|\(|sudo|time)\s*)+`)
	// shownRe is a variable whose value is put into the text. ${#NAME} and
	// ${NAME:+text} do not show it.
	shownRe = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?:\}|:?[-=?]|:[0-9 ]|[%#/^,]))`)
	// dumpRe is a command that lists every variable.
	dumpRe = regexp.MustCompile(`^(?:env|printenv|set|export|export -p|declare -x|declare -p)$`)
	// dotenvRe is cat of an .env file.
	dotenvRe = regexp.MustCompile(`^cat\s(?:.*[\s/])?\.env(?:\.[A-Za-z0-9_-]+)?(?:\s|$)`)
	sampleRe = regexp.MustCompile(`\.env\.(?:example|sample|template|dist)\b`)
)

// printed returns the secrets a script writes to the job log, by name, and
// whether it writes all variables there.
func printed(s string) (names []string, all bool) {
	cmds := commands(s)
	for i, c := range cmds {
		t := leadRe.ReplaceAllString(c.text, "")
		if c.piped && i+1 < len(cmds) {
			// sort and cat print what they get.
			next, _, _ := strings.Cut(cmds[i+1].text, " ")
			c.piped = next != "sort" && next != "cat" || cmds[i+1].piped || !cmds[i+1].toLog
		}
		if c.piped || !c.toLog {
			continue
		}
		word, _, _ := strings.Cut(t, " ")
		switch {
		case dumpRe.MatchString(t):
			all = true
		case word == "echo" || word == "printf":
			for _, m := range shownRe.FindAllStringSubmatch(t, -1) {
				if n := m[1] + m[2]; secretName(n) && !notSecret(n) {
					names = append(names, n)
				}
			}
		case word == "printenv":
			for _, n := range strings.Fields(t)[1:] {
				if secretName(n) && !notSecret(n) {
					names = append(names, n)
				}
			}
		case dotenvRe.MatchString(t) && !sampleRe.MatchString(t):
			names = append(names, ".env")
		}
	}
	return names, all
}

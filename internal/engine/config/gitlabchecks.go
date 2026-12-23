package config

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// glCheck runs the checks on one file. A node that aliases or merge keys
// put in several places is checked once, at the line it is written on.
type glCheck struct {
	*glFile
	ctx  context.Context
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

// glChecked are the keys of a job, of default and of the top of a file that
// are checked.
var glChecked = []string{"image", "services", "variables", "rules", "hooks", "parallel", "before_script", "script", "after_script"}

// file runs the checks that need only this file. Hidden jobs are checked
// too: they are what other jobs are made of.
func (k *glCheck) file() error {
	if err := k.includes(glIncludes(k.top.get("include"))); err != nil {
		return err
	}
	if err := k.key("rules", k.top.get("workflow").get("rules"), "workflow"); err != nil {
		return err
	}
	// The old place of the keys of default is the top of the file.
	if err := k.job("", k.top); err != nil {
		return err
	}
	for i, name := range k.top.keys {
		v := k.top.vals[i]
		if name != "default" && glReserved[name] || v.kind != yMapping {
			continue
		}
		if err := k.job(name, v); err != nil {
			return err
		}
		if err := k.includes(glIncludes(v.get("trigger").get("include"))); err != nil {
			return err
		}
	}
	return nil
}

func (k *glCheck) includes(incs []glInclude) error {
	for _, inc := range incs {
		var err error
		switch {
		case inc.remote != "":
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
	for _, key := range glChecked {
		if err := k.key(key, job.get(key), name); err != nil {
			return err
		}
	}
	return nil
}

// key checks n as the value of a key in glChecked. where goes into the
// fingerprint of a script's findings.
func (k *glCheck) key(key string, n *ynode, where string) error {
	if err := k.ctx.Err(); err != nil {
		return err
	}
	items := []*ynode{n}
	if n != nil && n.kind == ySequence {
		items = n.items
	}
	switch key {
	case "image":
		return k.image(n, false)
	case "variables":
		return k.variables(n)
	case "hooks":
		return k.script(n.get("pre_get_sources_script"), where+"\x00"+key, 0)
	case "parallel":
		if m := n.get("matrix"); m != nil && m.kind == ySequence {
			for _, it := range m.items {
				if err := k.variables(it); err != nil {
					return err
				}
			}
		}
		return nil
	case "services", "rules":
		for _, it := range items {
			var err error
			if key == "services" {
				err = k.image(it, true)
			} else {
				err = k.variables(it.get("variables"))
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	return k.script(n, where+"\x00"+key, 0)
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
	// The text of a variable stays out of the finding: it may be a secret.
	full, known := "", false
	if len(ref) <= maxImageLen {
		full, known = expand(ref, k.vars)
	}
	if !known {
		full = ref
	}
	if service && dindRe.MatchString(full) {
		if err := k.c.add(ruleGLDind, n.line, ref, ref); err != nil {
			return err
		}
	}
	name, digest, _ := strings.Cut(full, "@")
	tag := imageTag(name)
	switch {
	case digest != "":
	case tag == "latest", known && tag == "":
		return k.c.add(ruleGLUnpinnedImage, n.line, ref, ref)
	case known:
		return k.c.add(ruleGLImageNoDigest, n.line, ref, ref)
	}
	return nil
}

// maxImageLen bounds an image name, and a variable filled into one, so that
// filling in cannot make a long text out of a short one.
const maxImageLen = 1024

// glVars are the variables that have a fixed value.
func glVars(n *ynode) map[string]string {
	out := map[string]string{}
	if n == nil || n.kind != yMapping {
		return out
	}
	for i, name := range n.keys {
		if v, ok := glValue(n.vals[i]).str(); ok && len(v) <= maxImageLen && !strings.Contains(v, "$") {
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
// switch, nothing, or a word for "fill this in".
var plainRe = regexp.MustCompile(`(?i)^(?:[0-9]*|true|false|yes|no|on|off|null|none|` +
	`(?:(?:test|testing|secret|token|example|change-?_?me|dummy|fake|placeholder)[-_]?)+[0-9]{0,2})$`)

// For a database, which often lives as long as the job, the words everybody
// uses are no secret either.
var (
	databaseRe = regexp.MustCompile(`(?i)POSTGRES|^PG|MYSQL|MARIADB|MONGO|REDIS|RABBIT|MSSQL|MINIO|DATABASE|(?:^|_)DB_|TEST`)
	weakRe     = regexp.MustCompile(`(?i)^(?:(?:postgres|postgresql|mysql|mariadb|mongo|redis|rabbitmq|minio|minioadmin|guest|root|admin|user|test|testing|password|passwd|pass|secret|example|ci|gitlab|runner|default|app|db)[-_]?)+[0-9]{0,4}$`)
)

func plain(name, value string) bool {
	return plainRe.MatchString(value) || databaseRe.MatchString(name) && weakRe.MatchString(value)
}

// traceRe is a switch that is on: YAML's words for true, and what the
// runner takes.
var traceRe = regexp.MustCompile(`(?i)^(?:true|yes|on|t|1)$`)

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
		if err := k.variable(name, n.vals[i]); err != nil {
			return err
		}
	}
	return nil
}

func (k *glCheck) variable(name string, n *ynode) error {
	v := glValue(n)
	s, ok := v.str()
	if !ok || !k.first(v) {
		return nil
	}
	switch s = strings.TrimSpace(s); {
	case name == "CI_DEBUG_TRACE" && traceRe.MatchString(s):
		return k.c.add(ruleGLDebugTrace, v.line, "", "CI_DEBUG_TRACE")
	case rootSocket(s):
		return k.c.add(ruleGLDockerSocket, v.line, name, "variable\x00"+name)
	case secretName(name) && !notSecret(name) && !strings.Contains(s, "$") && !plain(name, s) &&
		!(strings.HasPrefix(name, "SECRET_") && nameRe.MatchString(s)):
		return k.c.add(ruleGLPlainSecret, v.line, name, name)
	}
	return nil
}

// notSecret says whether a name with a secret's word in it is about the
// secret and not the secret itself.
func notSecret(name string) bool {
	n := strings.ToUpper(name)
	if strings.HasPrefix(n, "SECRET_DETECTION_") {
		return true // settings of GitLab's own secret scanner
	}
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
	socketRe     = regexp.MustCompile(`[^\s:"'=,]*/docker\.sock\b`)
	// userSockRe is the socket of a rootless Docker, which is not root.
	userSockRe = regexp.MustCompile(`/user/|XDG_RUNTIME_DIR|HOME|~|/\.docker/`)
	mountRe    = regexp.MustCompile(`(docker\.sock):/[^\s:"']*docker\.sock\b`)
	commentRe  = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
)

// rootSocket says whether s names the socket of a Docker that runs as root.
func rootSocket(s string) bool {
	// The second path of a mount is inside the container.
	s = mountRe.ReplaceAllString(s, "$1 ")
	for _, p := range socketRe.FindAllString(s, -1) {
		if !userSockRe.MatchString(p) {
			return true
		}
	}
	return false
}

// script checks a script: a string, or a list whose items may be lists.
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
	if err := k.ctx.Err(); err != nil {
		return err
	}
	s = commentRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\\\n", " ")
	for _, t := range []struct {
		rule string
		hit  bool
	}{
		{ruleGLPipeToShell, pipeToShell(s)},
		{ruleGLPrivileged, privilegedRe.MatchString(s)},
		{ruleGLDockerSocket, rootSocket(s)},
	} {
		if t.hit {
			if err := k.c.add(t.rule, n.line, "", where); err != nil {
				return err
			}
		}
	}
	names, all := printed(k.ctx, s)
	if err := k.ctx.Err(); err != nil {
		return err
	}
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

// command is one simple command of a script. Text in single quotes, and
// what stands in $( ), <( ) and backquotes, is taken out: a shell leaves the
// first as it is, and the second goes to the command and not to the log.
type command struct {
	text  string
	into  int  // the command its output goes into, or -1
	toLog bool // its output is not sent to a file
}

// block is an open if, for, while or case.
type block struct {
	start  int // where it began in the commands
	isCase bool
}

// openRe is the word that opens a block, behind what may stand before it.
var openRe = regexp.MustCompile(`^(?:(?:then|do|else|!|\{|\()\s+)*(if|for|while|until|case|select)\s`)

// maxGroups bounds the nesting of { }, ( ) and blocks that is followed.
const maxGroups = 64

// commands splits a script at newlines, ;, &, | and the like outside quotes.
// It knows comments, here-documents, and a redirect or a pipe behind { } or
// ( ). It is no shell. It reads every character once, and stops when
// ctx ends.
func commands(ctx context.Context, s string) []command {
	var (
		out    []command
		b      strings.Builder
		quote  byte
		inner  []byte   // the quote to go back to, for each open $( or ( in it
		groups []int    // where the open { and ( began in out
		closed = -1     // where the group that just closed began
		blocks []block  // the open if, for, while and case
		docs   []string // the ends of here-documents that begin at the next line
	)
	toLog := true
	end := func(piped bool) {
		t := strings.TrimSpace(b.String())
		if closed >= 0 {
			t = "" // only redirects stand behind a group
		}
		switch first, _, _ := strings.Cut(t[:min(len(t), 64)], " "); first {
		case "done", "fi", "esac":
			t = ""
			if n := len(blocks) - 1; n >= 0 {
				closed, blocks = blocks[n].start, blocks[:n]
			}
		default:
			word := openRe.FindStringSubmatch(t[:min(len(t), 64)])
			if word != nil && len(blocks) < maxGroups {
				blocks = append(blocks, block{len(out), word[1] == "case"})
			}
		}
		if closed >= 0 && (piped || !toLog) {
			for i := closed; i < len(out); i++ {
				if out[i].into < 0 {
					out[i].toLog = out[i].toLog && toLog
					if piped {
						out[i].into = len(out)
					}
				}
			}
		}
		closed = -1
		if t != "" {
			into := -1
			if piped {
				into = len(out) + 1
			}
			out = append(out, command{t, into, toLog})
		}
		b.Reset()
		toLog = true
	}
	blank := func() bool { // nothing of a command yet
		t := b.String()
		return len(t) < 64 && strings.TrimSpace(leadRe.ReplaceAllString(strings.TrimSpace(t)+" ", "")) == ""
	}
	// write leaves out the spaces before a command, so that its start is found
	// without a search.
	write := func(c byte) {
		if b.Len() > 0 || c != ' ' && c != '\t' && c != '\r' {
			b.WriteByte(c)
		}
	}
	put := func(c byte) {
		if len(inner) == 0 {
			write(c)
		}
	}
	for i, n := 0, 0; i < len(s); i, n = i+1, n+1 {
		step()
		if n%4096 == 0 && ctx.Err() != nil {
			return nil
		}
		c := s[i]
		next := byte(0)
		if i+1 < len(s) {
			next = s[i+1]
		}
		wordStart := i == 0 || strings.IndexByte(" \t\n;&|(", s[i-1]) >= 0
		switch {
		case c == '\\' && quote != '\'' && next != 0:
			i++ // the next character stands for itself
			if next != '$' {
				put(next)
			}
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				j = len(s) - i - 2
			}
			i += j + 1
		case c == '$' && next == '(', quote == 0 && (c == '<' || c == '>') && next == '(':
			inner = append(inner, quote)
			quote = 0
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			} else {
				put(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && wordStart:
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case len(inner) > 0:
			switch c {
			case '(':
				inner = append(inner, 0)
			case ')':
				quote = inner[len(inner)-1]
				inner = inner[:len(inner)-1]
			}
		case (c == '(' || c == '{' && (next == ' ' || next == '\n')) && blank() && len(groups) < maxGroups:
			end(false)
			groups = append(groups, len(out))
		case c == ')' && strings.HasPrefix(b.String(), "case "):
			end(false)
		case c == ')' && len(blocks) > 0 && blocks[len(blocks)-1].isCase &&
			(len(groups) == 0 || blocks[len(blocks)-1].start >= groups[len(groups)-1]):
			b.Reset() // the pattern of an arm
		case (c == ')' || c == '}' && blank()) && len(groups) > 0:
			end(false)
			closed = groups[len(groups)-1]
			groups = groups[:len(groups)-1]
		case c == '<' && next == '<':
			i++
			if i+1 < len(s) && s[i+1] == '<' {
				i++ // a here-string
				break
			}
			j := i + 1
			for j < len(s) && strings.IndexByte("- \t'\"\\", s[j]) >= 0 {
				j++
			}
			k := j
			for k < len(s) && strings.IndexByte(" \t\n'\";|&<>)", s[k]) < 0 {
				k++
			}
			if k > j {
				docs = append(docs, s[j:k])
			}
			for k < len(s) && (s[k] == '\'' || s[k] == '"') {
				k++
			}
			i = k - 1
		case c == '\n':
			end(false)
			for _, d := range docs {
				for i+1 < len(s) {
					line, _, _ := strings.Cut(s[i+1:], "\n")
					i += len(line) + 1
					if strings.TrimSpace(line) == d {
						break
					}
				}
			}
			docs = nil
		case c == '|' && next == '|', c == '&' && next == '&':
			i++
			end(false)
		case c == '|':
			if next == '&' {
				i++
			}
			end(true)
		case c == '>', c == '&' && next == '>':
			stderr := b.String() == "2" || strings.HasSuffix(b.String(), " 2")
			for i+1 < len(s) && strings.IndexByte("> \t", s[i+1]) >= 0 {
				i++
			}
			rest := s[i+1:]
			if !stderr && !strings.HasPrefix(rest, "&") && !strings.HasPrefix(rest, "/dev/std") && !strings.HasPrefix(rest, "/dev/tty") {
				toLog = false
			}
			b.WriteByte('>')
		case c == '&' && strings.HasSuffix(b.String(), ">"):
			b.WriteByte(c)
		case c == ';', c == '&':
			end(false)
		default:
			write(c)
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

// passRe is a command that prints what it gets, as it is or in a form that is
// easy to turn back.
var passRe = regexp.MustCompile(`^(?:sort|cat|tee|base64|xxd|rev|uniq|nl)(?:\s|$)`)

// printed returns the secrets a script writes to the job log, by name, and
// whether it writes all variables there.
func printed(ctx context.Context, s string) (names []string, all bool) {
	cmds := commands(ctx, s)
	logged := make([]bool, len(cmds)) // whether the output gets to the log
	for i := len(cmds) - 1; i >= 0; i-- {
		c := cmds[i]
		t := leadRe.ReplaceAllString(c.text, "")
		logged[i] = c.toLog
		if c.into >= 0 {
			logged[i] = c.toLog && c.into < len(cmds) && logged[c.into] &&
				passRe.MatchString(leadRe.ReplaceAllString(cmds[c.into].text, ""))
		}
		if !logged[i] {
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
	slices.Reverse(names)
	return names, all
}

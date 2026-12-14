package config

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// stage is one FROM stage of a Dockerfile.
type stage struct {
	name     string // the AS name, in lower case; "" without one
	fromLine int
	parent   int    // index of the stage it is built FROM, or -1
	user     string // the last USER, as written; "" when none
	userLine int
	vars     map[string]string // ARG and ENV values in the stage
	env      map[string]string // ENV values, which a stage built FROM this one inherits
}

// checkDockerfile parses one Dockerfile and runs its checks. It returns
// the findings, the number capped, and stops when ctx is done.
func checkDockerfile(ctx context.Context, src []byte, file string) ([]finding.Finding, int, error) {
	df, err := parseDockerfile(src)
	if err != nil {
		return nil, 0, err
	}
	var (
		c      = &collector{file: file}
		stages []*stage
		global = map[string]string{} // ARG defaults before the first FROM
	)
	add := c.add
	for _, in := range df.ins {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		var cur *stage
		if len(stages) > 0 {
			cur = stages[len(stages)-1]
		}
		switch in.cmd {
		case "FROM":
			st, err := fromStage(in, df.escape, stages, global)
			if err != nil {
				return nil, 0, err
			}
			if p := st.stage.parent; p >= 0 {
				// A stage built FROM another inherits its ENV.
				for k, v := range stages[p].env {
					st.stage.env[k], st.stage.vars[k] = v, v
				}
			}
			stages = append(stages, st.stage)
			if st.check != "" {
				if err := add(st.check, in.line, st.image, st.image); err != nil {
					return nil, 0, err
				}
			}
		case "ARG", "ENV":
			for _, p := range pairs(in, df.escape) {
				if p.set {
					if cur == nil {
						global[p.name] = p.value
					} else {
						cur.vars[p.name] = p.value
						if in.cmd == "ENV" {
							cur.env[p.name] = p.value
						}
					}
				} else if in.cmd == "ARG" && cur != nil {
					// ARG NAME in a stage takes the global default.
					if v, ok := global[p.name]; ok {
						cur.vars[p.name] = v
					}
				}
				if p.set && p.value != "" && secretName(p.name) {
					if err := add(ruleSecretVariable, in.line, p.name, in.cmd+"\x00"+p.name); err != nil {
						return nil, 0, err
					}
				}
			}
		case "USER":
			ws := words(in.args, df.escape)
			if len(ws) != 1 {
				return nil, 0, errDockerfile
			}
			cur.user, cur.userLine = ws[0], in.line
		case "ADD":
			if url, ok := remoteAdd(in, df.escape); ok {
				if err := add(ruleAddRemoteURL, in.line, "", url); err != nil {
					return nil, 0, err
				}
			}
		case "RUN":
			if pipeToShell(runText(in)) {
				if err := add(rulePipeToShell, in.line, "", runText(in)); err != nil {
					return nil, 0, err
				}
			}
		case "ONBUILD":
			// An ONBUILD instruction runs in the images built from this one;
			// its RUN and ADD are checked the same way.
			oc, oa, _ := strings.Cut(in.args, " ")
			sub := instruction{cmd: strings.ToUpper(oc), args: strings.TrimSpace(oa), heredocs: in.heredocs, line: in.line}
			switch sub.cmd {
			case "RUN":
				if pipeToShell(runText(sub)) {
					if err := add(rulePipeToShell, in.line, "", "ONBUILD\x00"+runText(sub)); err != nil {
						return nil, 0, err
					}
				}
			case "ADD":
				if url, ok := remoteAdd(sub, df.escape); ok {
					if err := add(ruleAddRemoteURL, in.line, "", "ONBUILD\x00"+url); err != nil {
						return nil, 0, err
					}
				}
			}
		}
	}
	final := len(stages) - 1
	if root, line := runsAsRoot(stages, final); root {
		if err := add(ruleRootUser, line, "", "final stage"); err != nil {
			return nil, 0, err
		}
	}
	return c.out, c.capped, nil
}

// fromResult is what fromStage makes of a FROM.
type fromResult struct {
	stage *stage
	check string // the rule to report for the image, or ""
	image string // the image as written, for the title
}

// fromStage reads a FROM instruction: [--flag=value...] image [AS name].
func fromStage(in instruction, escape byte, stages []*stage, global map[string]string) (fromResult, error) {
	ws := words(in.args, escape)
	for len(ws) > 0 && strings.HasPrefix(ws[0], "--") {
		ws = ws[1:]
	}
	st := &stage{fromLine: in.line, parent: -1, vars: map[string]string{}, env: map[string]string{}}
	switch {
	case len(ws) == 1:
	case len(ws) == 3 && strings.EqualFold(ws[1], "AS") && ws[2] != "":
		st.name = strings.ToLower(ws[2])
	default:
		return fromResult{}, errDockerfile
	}
	image := ws[0]
	res := fromResult{stage: st, image: image}
	for i, s := range stages {
		if s.name != "" && s.name == strings.ToLower(image) {
			st.parent = i
			return res, nil
		}
	}
	resolved, ok := expand(image, global)
	if !ok || resolved == "" {
		return res, nil // a variable the file does not set: not reported
	}
	for i, s := range stages {
		if s.name != "" && s.name == strings.ToLower(resolved) {
			st.parent = i
			return res, nil
		}
	}
	if strings.EqualFold(resolved, "scratch") {
		return res, nil
	}
	name, digest, hasDigest := strings.Cut(resolved, "@")
	switch {
	case hasDigest && digest != "":
	case imageTag(name) == "" || imageTag(name) == "latest":
		res.check = ruleUnpinnedBase
	default:
		res.check = ruleBaseNoDigest
	}
	return res, nil
}

// imageTag returns the tag of an image reference without a digest: the
// text after the last colon of the last path part, so a registry port is
// not a tag.
func imageTag(ref string) string {
	last := ref[strings.LastIndex(ref, "/")+1:]
	if i := strings.LastIndex(last, ":"); i >= 0 {
		return last[i+1:]
	}
	return ""
}

// varRe is $NAME or ${NAME} or ${NAME:-default} and the other forms with a
// colon.
var varRe = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+][^}]*)?\})`)

// expand replaces $NAME and ${NAME} in s with vars. It says false when a
// variable has no value there, or a ${...} form is not one it knows.
func expand(s string, vars map[string]string) (string, bool) {
	ok := true
	out := varRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := varRe.FindStringSubmatch(m)
		name := sm[1] + sm[2]
		v, has := vars[name]
		if !has {
			// ${NAME:-default} with NAME unset takes the default.
			if i := strings.Index(m, ":-"); i >= 0 {
				return m[i+2 : len(m)-1]
			}
			ok = false
		}
		return v
	})
	if strings.Contains(out, "$") {
		return "", false
	}
	return out, ok
}

// runsAsRoot says whether stage i runs as root, and the line to report:
// the root USER, or the stage's FROM when it has none.
func runsAsRoot(stages []*stage, i int) (bool, int) {
	if i < 0 {
		return false, 0
	}
	line := stages[i].fromLine
	for seen := 0; i >= 0 && seen <= len(stages); seen++ {
		s := stages[i]
		if s.user != "" {
			u := s.user
			if strings.Contains(u, "$") {
				v, ok := expand(u, s.vars)
				if !ok {
					return false, 0 // set by a variable the file does not give
				}
				u = v
			}
			user, _, _ := strings.Cut(strings.TrimSpace(u), ":")
			if n, err := strconv.Atoi(user); user == "root" || (err == nil && n == 0) {
				return true, s.userLine
			}
			return false, 0
		}
		i = s.parent
	}
	return true, line
}

// secretParts are the parts of a variable name that mark a secret.
var secretParts = []string{"PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY"}

// secretName says whether an ARG or ENV name looks like it holds a
// secret. A name for a file, a path or a folder holding the secret does
// not.
func secretName(name string) bool {
	n := strings.ToUpper(name)
	for _, s := range []string{"_FILE", "_PATH", "_DIR"} {
		if strings.HasSuffix(n, s) {
			return false
		}
	}
	for _, p := range secretParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// remoteAdd returns the first http or https source of an ADD without
// --checksum, and whether there is one.
func remoteAdd(in instruction, escape byte) (string, bool) {
	ws, isJSON := jsonForm(in.args)
	if !isJSON {
		ws = words(in.args, escape)
	}
	var srcs []string
	for _, w := range ws {
		if !isJSON && strings.HasPrefix(w, "--") {
			if strings.HasPrefix(strings.ToLower(w), "--checksum=") {
				return "", false
			}
			continue
		}
		srcs = append(srcs, w)
	}
	if len(srcs) > 0 {
		srcs = srcs[:len(srcs)-1] // the last word is the destination
	}
	for _, s := range srcs {
		l := strings.ToLower(s)
		if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			return s, true
		}
	}
	return "", false
}

// runText is the script of a RUN: the shell form, the JSON form joined by
// spaces, and the heredoc bodies.
func runText(in instruction) string {
	t := in.args
	if ws, ok := jsonForm(in.args); ok {
		t = strings.Join(ws, " ")
	}
	if len(in.heredocs) > 0 {
		// A backslash at a line end continues the line in a heredoc script.
		t += "\n" + strings.ReplaceAll(strings.Join(in.heredocs, "\n"), "\\\n", " ")
	}
	return t
}

// The shapes of a download run by a shell.
var (
	shells    = `(?:/usr/bin/|/bin/|/usr/local/bin/)?(?:ba|z|da|k|a)?sh`
	pipeRe    = regexp.MustCompile(`\b(?:curl|wget)\b[^|\n]*(?:\|[^|\n]+)*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?` + shells + `\b`)
	substRe   = regexp.MustCompile(`\b` + shells + `\s+(?:-\S+\s+)*["']?(?:\$\(|<\(|` + "`" + `)\s*(?:curl|wget)\b`)
	processRe = regexp.MustCompile(`\b` + shells + `\s*<\s*<\(\s*(?:curl|wget)\b`)
)

// pipeToShell says whether a RUN script runs a download through a shell.
func pipeToShell(script string) bool {
	return pipeRe.MatchString(script) || substRe.MatchString(script) || processRe.MatchString(script)
}

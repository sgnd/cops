package config

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// instruction is one instruction of a Dockerfile: its keyword in upper
// case, the text after it with line continuations joined, the bodies of
// its heredocs, and the line it starts on.
type instruction struct {
	cmd      string
	args     string
	heredocs []string
	line     int
}

// knownInstructions are every instruction of the Dockerfile format.
var knownInstructions = map[string]bool{
	"ADD": true, "ARG": true, "CMD": true, "COPY": true, "ENTRYPOINT": true, "ENV": true,
	"EXPOSE": true, "FROM": true, "HEALTHCHECK": true, "LABEL": true, "MAINTAINER": true,
	"ONBUILD": true, "RUN": true, "SHELL": true, "STOPSIGNAL": true, "USER": true,
	"VOLUME": true, "WORKDIR": true,
}

// The parser directives the reader knows; any other is a comment, as the
// format says.
var directiveRe = regexp.MustCompile(`^#\s*([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(.*?)\s*$`)

// heredocRe is a word that starts a heredoc: <<WORD, <<-WORD, <<"WORD",
// <<'WORD'. As in the format, it must be a word of its own, so a shift
// such as $((1<<3)) or cat<<x is not one.
var heredocRe = regexp.MustCompile(`^<<(-?)(?:"([A-Za-z0-9_.-]+)"|'([A-Za-z0-9_.-]+)'|([A-Za-z0-9_.-]+))$`)

// maxHeredocs bounds the heredocs of one instruction.
const maxHeredocs = 16

// dockerfile is a parsed Dockerfile: its instructions and its escape
// character.
type dockerfile struct {
	ins    []instruction
	escape byte
}

// parseDockerfile reads src. Every error is errDockerfile.
func parseDockerfile(src []byte) (dockerfile, error) {
	if bytes.IndexByte(src, 0) >= 0 || !utf8.Valid(src) {
		return dockerfile{}, errDockerfile
	}
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	escape := byte('\\')

	i := 0
	// Parser directives: only at the very top, each once, before any
	// other line, blank lines and comments included.
	seen := map[string]bool{}
	for ; i < len(lines); i++ {
		m := directiveRe.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if m == nil {
			break
		}
		key := strings.ToLower(m[1])
		if key != "escape" && key != "syntax" && key != "check" {
			break // an unknown directive is a comment, and ends the directives
		}
		if seen[key] {
			return dockerfile{}, errDockerfile
		}
		seen[key] = true
		if key == "escape" {
			switch m[2] {
			case `\`:
				escape = '\\'
			case "`":
				escape = '`'
			default:
				return dockerfile{}, errDockerfile
			}
		}
	}

	var out []instruction
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		start := i + 1
		// Join continuation lines. Comment lines and blank lines inside a
		// continuation are dropped, as the format does.
		var b strings.Builder
		cur := strings.TrimLeft(lines[i], " \t")
		i++
		for {
			t := strings.TrimRight(cur, " \t")
			if len(t) > 0 && t[len(t)-1] == escape {
				b.WriteString(t[:len(t)-1])
				for i < len(lines) {
					nt := strings.TrimSpace(lines[i])
					if nt == "" || strings.HasPrefix(nt, "#") {
						i++
						continue
					}
					break
				}
				if i >= len(lines) {
					break // a continuation at the end of the file ends the instruction
				}
				cur = lines[i]
				i++
				continue
			}
			b.WriteString(cur)
			break
		}
		logical := b.String()
		logical = strings.TrimSpace(logical)
		cmd, args := logical, ""
		if k := strings.IndexAny(logical, " \t"); k >= 0 {
			cmd, args = logical[:k], logical[k+1:]
		}
		cmd = strings.ToUpper(cmd)
		if !knownInstructions[cmd] {
			return dockerfile{}, errDockerfile
		}
		in := instruction{cmd: cmd, args: strings.TrimSpace(args), line: start}
		// Heredocs, for RUN, COPY and ADD (and those under ONBUILD): the
		// lines after the instruction up to the closing word.
		if hasHeredocs(in) {
			var ms [][]string
			for _, f := range strings.Fields(in.args) {
				if m := heredocRe.FindStringSubmatch(f); m != nil {
					ms = append(ms, m)
				}
			}
			if len(ms) > maxHeredocs {
				return dockerfile{}, errDockerfile
			}
			for _, m := range ms {
				word := m[2] + m[3] + m[4]
				var body strings.Builder
				closed := false
				for i < len(lines) {
					l := lines[i]
					i++
					cmp := l
					if m[1] == "-" {
						cmp = strings.TrimLeft(l, "\t")
					}
					if cmp == word {
						closed = true
						break
					}
					body.WriteString(l)
					body.WriteByte('\n')
				}
				if !closed {
					return dockerfile{}, errDockerfile
				}
				in.heredocs = append(in.heredocs, body.String())
			}
		}
		out = append(out, in)
	}
	if err := checkStructure(out); err != nil {
		return dockerfile{}, err
	}
	return dockerfile{ins: out, escape: escape}, nil
}

// hasHeredocs says whether the instruction may carry heredocs.
func hasHeredocs(in instruction) bool {
	cmd, args := in.cmd, in.args
	if cmd == "ONBUILD" {
		c, a, _ := strings.Cut(args, " ")
		cmd, args = strings.ToUpper(c), a
	}
	switch cmd {
	case "RUN", "COPY", "ADD":
		return !strings.HasPrefix(strings.TrimSpace(args), "[") && strings.Contains(args, "<<")
	}
	return false
}

// checkStructure refuses a file with no FROM, or with an instruction
// other than ARG before the first FROM.
func checkStructure(ins []instruction) error {
	for _, in := range ins {
		switch in.cmd {
		case "FROM":
			return nil
		case "ARG":
		default:
			return errDockerfile
		}
	}
	return errDockerfile
}

// jsonForm returns the JSON-array form of args, and whether args is one.
// Text that starts with [ but is not a JSON array of strings is the shell
// form, as the format reads it.
func jsonForm(args string) ([]string, bool) {
	a := strings.TrimSpace(args)
	if !strings.HasPrefix(a, "[") {
		return nil, false
	}
	var out []string
	if err := json.Unmarshal([]byte(a), &out); err != nil {
		return nil, false
	}
	return out, true
}

// words splits shell-form text into words: runs of text outside quotes
// separated by blanks; quotes are taken off, and escape keeps the next
// character as it is. It is enough for flags, image names and ARG and
// ENV pairs; it does no variable expansion.
func words(s string, escape byte) []string {
	var (
		out   []string
		cur   strings.Builder
		in    bool // inside a word
		quote byte
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == escape && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, in = c, true
		case c == escape && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			in = true
		case c == ' ' || c == '\t' || c == '\n':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// pair is one NAME=value of an ARG or ENV. set says a value was given.
type pair struct {
	name  string
	value string
	set   bool
}

// pairs reads the NAME=value pairs of an ARG or ENV instruction. ENV also
// has the old form "ENV NAME value with spaces".
func pairs(in instruction, escape byte) []pair {
	ws := words(in.args, escape)
	if len(ws) == 0 {
		return nil
	}
	if in.cmd == "ENV" && !strings.Contains(ws[0], "=") {
		a := strings.TrimSpace(in.args)
		rest := ""
		if k := strings.IndexAny(a, " \t"); k >= 0 {
			rest = strings.TrimSpace(a[k+1:])
		}
		return []pair{{name: ws[0], value: rest, set: rest != ""}}
	}
	var out []pair
	for _, w := range ws {
		name, value, set := strings.Cut(w, "=")
		out = append(out, pair{name: name, value: value, set: set})
	}
	return out
}

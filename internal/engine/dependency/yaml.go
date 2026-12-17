package dependency

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

var errYAML = errors.New("not the YAML a package manager writes")

// yamlWalk reads a lockfile of pnpm or Yarn: YAML that a program wrote, one
// key on a line, with two spaces for each level. It calls visit for a key
// with its level and the text after its colon, and goes on to the keys below
// it when visit says so; else it passes over all that is indented further.
// Before every document visit is called with level -1.
//
// It does not know the rest of YAML and refuses it: another indentation, an
// anchor, an alias, a tag, a merge key, a key in braces, and on every line,
// also those passed over, quotes or brackets that are not closed on it. Only
// a block scalar (| or >) goes on over lines. So a file written in another
// way cannot hold a package that this reader does not see. A full YAML parser was tried and takes minutes for a file of a
// megabyte that is made for it; this one takes time by the size of the file.
func yamlWalk(src []byte, visit func(level int, key, val string) (into bool, err error)) error {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	if !utf8.Valid(src) || bytes.ContainsAny(src, "\r\x00") {
		return errYAML // a lone \r is the end of a line to YAML
	}
	if _, err := visit(-1, "", ""); err != nil {
		return err
	}
	level := 0     // the deepest level a key may have now
	passed := -1   // the indentation below which lines are passed over, or -1
	long := ""     // a key that stood on a line of its own, after "? "
	longAt := -1   // its level, or -1
	begun := false // whether the document has a key
	scalar := -1   // lines indented further are the text of a block scalar, or -1
	key := func(n int, text string) error {
		k, val, ok := yamlKey(text)
		if !ok {
			return errYAML
		}
		into, err := visit(n, k, val)
		if into {
			level, passed = n+1, -1
		} else {
			level, passed = n, 2*n
		}
		return err
	}
	for l := range strings.Lines(string(src)) {
		l = strings.TrimRight(l, " \n")
		text := strings.TrimLeft(l, " ")
		indent := len(l) - len(text)
		if scalar >= 0 && (text == "" || indent > scalar) {
			continue
		}
		scalar = -1
		if text == "" || text[0] == '#' {
			continue
		}
		block, ok := yamlLine(text)
		if !ok {
			return errYAML
		}
		if block {
			scalar = indent
		}
		if passed >= 0 && indent > passed {
			continue
		}
		n := indent / 2
		if indent%2 != 0 || n > level {
			return errYAML
		}
		if l == "---" {
			if begun {
				if _, err := visit(-1, "", ""); err != nil {
					return err
				}
			}
			begun, level, passed = false, 0, -1
			continue
		}
		begun = true
		if longAt >= 0 {
			// The value of the long key: nothing, {}, or its first key.
			rest, ok := strings.CutPrefix(text, ":")
			if !ok || n != longAt || (rest != "" && rest[0] != ' ') {
				return errYAML
			}
			rest = strings.TrimLeft(rest, " ")
			longAt = -1
			val := ""
			if rest == "{}" {
				val, rest = rest, ""
			}
			into, err := visit(n, long, val)
			if err != nil {
				return err
			}
			level, passed = n, 2*n
			if into {
				level, passed = n+1, -1
				if rest != "" {
					if err := key(n+1, rest); err != nil {
						return err
					}
				}
			}
			continue
		}
		if rest, ok := strings.CutPrefix(text, "? "); ok {
			k, after, ok := yamlScalar(rest)
			if !ok || after != "" {
				return errYAML
			}
			long, longAt = k, n
			continue
		}
		if err := key(n, text); err != nil {
			return err
		}
	}
	if longAt >= 0 {
		return errYAML
	}
	return nil
}

// yamlKey splits a line into its key and the text after the colon, without a
// comment.
func yamlKey(s string) (key, val string, ok bool) {
	if s[0] == '"' || s[0] == '\'' {
		if key, val, ok = yamlScalar(s); !ok {
			return "", "", false
		}
		if val, ok = strings.CutPrefix(val, ":"); !ok || (val != "" && val[0] != ' ') {
			return "", "", false
		}
	} else if key, val, ok = strings.Cut(s, ": "); !ok {
		if key, ok = strings.CutSuffix(s, ":"); !ok {
			return "", "", false
		}
	}
	if s[0] != '"' && s[0] != '\'' && !yamlPlain(key) {
		return "", "", false
	}
	val = strings.TrimLeft(val, " \t")
	if strings.HasPrefix(val, "#") {
		val = ""
	}
	return key, val, true
}

// yamlPlain says whether s is text that needs no quotes: what starts with a
// sign of YAML, or holds a comment or a key, does.
func yamlPlain(s string) bool {
	return s != "" && s != "<<" && !strings.ContainsRune("&*!|>%@`\"'{}[],#?:- \t", rune(s[0])) &&
		!strings.Contains(s, " #") && !strings.Contains(s, ": ") && !strings.ContainsAny(s[len(s)-1:], ": \t") && !strings.Contains(s, "\t")
}

// yamlScalar takes a text from the start of s, with or without quotes, and
// returns what comes after it. In double quotes only what JSON knows as well
// is read.
func yamlScalar(s string) (text, rest string, ok bool) {
	switch {
	case s == "":
		return "", "", false
	case s[0] == '\'':
		for i := 1; i < len(s); i++ {
			if s[i] != '\'' {
				continue
			}
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return strings.ReplaceAll(s[1:i], "''", "'"), s[i+1:], true
		}
		return "", "", false
	case s[0] == '"':
		return jsonWord(s)
	}
	s, _, _ = strings.Cut(s, " #")
	s = strings.TrimRight(s, " ")
	return s, "", yamlPlain(s)
}

// yamlText is the text of a value that is one scalar, or "".
func yamlText(val string) string {
	s, rest, ok := yamlScalar(val)
	if rest = strings.TrimLeft(rest, " "); !ok || (rest != "" && rest[0] != '#') {
		return ""
	}
	return s
}

// jsonWord takes a JSON string from the start of s.
func jsonWord(s string) (word, rest string, ok bool) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			err := json.Unmarshal([]byte(s[:i+1]), &word)
			return word, s[i+1:], err == nil
		}
	}
	return "", "", false
}

// yamlLine checks one line, without its indentation, and says whether it
// ends with the sign of a block scalar. It refuses what could go on over the
// next line (a quote or a bracket that is not closed), an anchor, an alias,
// a tag, a directive and a tab.
func yamlLine(s string) (block, ok bool) {
	if strings.ContainsRune(s, '\t') {
		return false, false
	}
	var open []byte // the brackets not closed yet
	start := true   // whether a scalar may start here, else one has ended
	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' {
			i++
			continue
		}
		comment := c == '#' && i > 0 && s[i-1] == ' '
		if comment {
			return false, len(open) == 0
		}
		if !start {
			// After a quoted scalar, a bracket or a scalar in brackets.
			switch {
			case c == ':' && (i+1 == len(s) || strings.IndexByte(" ,]}", s[i+1]) >= 0):
				start = true
			case c == ',' && len(open) > 0:
				start = true
			case (c == ']' || c == '}') && len(open) > 0 && open[len(open)-1] == c-2:
				open = open[:len(open)-1]
			default:
				return false, false
			}
			i++
			continue
		}
		switch {
		case c == '\'' || c == '"':
			_, rest, ok := yamlScalar(s[i:])
			if !ok {
				return false, false
			}
			i, start = len(s)-len(rest), false
		case c == '{' || c == '[':
			open = append(open, c)
			i++
		case (c == ']' || c == '}') && len(open) > 0:
			start = false // an empty pair, or a comma before the end
		case (c == '|' || c == '>') && len(open) == 0:
			r := s[i+1:]
			if r != "" && (r[0] == '-' || r[0] == '+') {
				r = r[1:]
			}
			t := strings.TrimLeft(r, " ")
			return true, t == "" || (t[0] == '#' && len(t) < len(r))
		case strings.IndexByte("&*!%@`|>]},#", c) >= 0:
			return false, false
		case (c == '-' || c == '?' || c == ':') && (i+1 == len(s) || s[i+1] == ' '):
			if len(open) > 0 {
				return false, false
			}
			i++
		default:
			// A plain scalar: in brackets it ends at a comma or a bracket.
			j := i
			for ; j < len(s); j++ {
				d := s[j]
				end := j+1 == len(s) || s[j+1] == ' '
				if d == ':' && (end || (len(open) > 0 && strings.IndexByte(",]}", s[j+1]) >= 0)) {
					break
				}
				if d == '#' && s[j-1] == ' ' {
					break
				}
				if len(open) > 0 && strings.IndexByte(",[]{}", d) >= 0 {
					break
				}
			}
			i, start = j, false
		}
	}
	return false, len(open) == 0
}

// yamlFlowField returns the field key of a mapping in braces on one line,
// such as {integrity: sha512-x, type: git}, or "" when it does not have it.
// A mapping it cannot read, or with the key twice, is refused.
func yamlFlowField(val, key string) (string, bool) {
	s, ok := strings.CutPrefix(val, "{")
	if !ok {
		return "", false
	}
	found, seen := "", false
	for {
		s = strings.TrimLeft(s, " ")
		if rest, ok := strings.CutPrefix(s, "}"); ok {
			return found, strings.TrimSpace(rest) == ""
		}
		var k, v string
		if s != "" && (s[0] == '"' || s[0] == '\'') {
			if k, s, ok = yamlScalar(s); !ok {
				return "", false
			}
			if s, ok = strings.CutPrefix(s, ":"); !ok {
				return "", false
			}
		} else if k, s, ok = strings.Cut(s, ": "); !ok {
			return "", false
		}
		s = strings.TrimLeft(s, " ")
		if s != "" && (s[0] == '"' || s[0] == '\'') {
			if v, s, ok = yamlScalar(s); !ok {
				return "", false
			}
		} else {
			i := strings.IndexAny(s, ",}")
			if i < 0 {
				return "", false
			}
			v, s = strings.TrimRight(s[:i], " "), s[i:]
		}
		if k == key {
			if seen {
				return "", false
			}
			found, seen = v, true
		}
		s = strings.TrimLeft(s, " ")
		if rest, ok := strings.CutPrefix(s, ","); ok {
			s = rest
		} else if !strings.HasPrefix(s, "}") {
			return "", false
		}
	}
}

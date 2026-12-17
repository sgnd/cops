package secret

import (
	"bytes"
	"hash/maphash"
	"regexp/syntax"
)

// The versions of a file differ in a few lines, and a regex is slow beside
// everything else the engine does. So a rule whose matches stay in one line
// is run line by line, and a line in which it found nothing is not given to
// it again.

// maxDull bounds the lines that are remembered; past it lines are only
// checked again.
const maxDull = 4 << 20

// dullLines are the lines a rule found nothing in, by a hash. The hash has a
// seed of its own for each scan, so nobody can write a line that has the
// hash of another.
type dullLines struct {
	seed maphash.Seed
	seen map[dullLine]struct{}
}

type dullLine struct {
	rule *rule
	hash uint64
}

// find is FindAllSubmatchIndex over the content, for at most one match more
// than the engine looks at.
func (s *tally) find(r *rule, content []byte) [][]int {
	if !r.byLine {
		return r.regex.FindAllSubmatchIndex(content, maxMatches+1)
	}
	d := &s.dull
	if d.seen == nil {
		d.seed, d.seen = maphash.MakeSeed(), map[dullLine]struct{}{}
	}
	var all [][]int
	for at := 0; at < len(content) && len(all) <= maxMatches; {
		line := content[at:]
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		key := dullLine{r, maphash.Bytes(d.seed, line)}
		if _, ok := d.seen[key]; !ok {
			found := r.regex.FindAllSubmatchIndex(line, maxMatches+1-len(all))
			for _, m := range found {
				for i := range m {
					if m[i] >= 0 {
						m[i] += at
					}
				}
			}
			all = append(all, found...)
			if len(found) == 0 && len(d.seen) < maxDull {
				d.seen[key] = struct{}{}
			}
		}
		at += len(line) + 1
	}
	return all
}

// staysInLine says whether a match of the regex never holds a line end and
// does not depend on where the text begins or ends, so that running it line
// by line finds the same.
func staysInLine(p string) bool {
	re, err := syntax.Parse(p, syntax.Perl)
	return err == nil && inLine(re)
}

func inLine(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpBeginText, syntax.OpEndText:
		return false
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r == '\n' {
				return false
			}
		}
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i] <= '\n' && '\n' <= re.Rune[i+1] {
				return false
			}
		}
	}
	for _, sub := range re.Sub {
		if !inLine(sub) {
			return false
		}
	}
	return true
}

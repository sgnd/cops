package dependency

// readSibling reads the file at rel, a path of forward slashes below the scan
// root, that a file being read names: an include of requirements, a parent
// pom. It says false when there is none, and counts one it will not read (a
// link, a file over the size limit). It never reads outside the scan root.
type readSibling func(rel string, s *Summary) ([]byte, bool)

// siblings reads and parses the files that files name, once a scan: a parent
// pom or a file of requirements that many files name is read once, and what
// reading it counted is counted again for each file that names it. A nil
// siblings reads nothing.
type siblings struct {
	read readSibling
	poms map[string]*sibling[*pomDoc]
	reqs map[string]*sibling[*reqFile]
}

// sibling is one file, parsed, and what reading it counted.
type sibling[T any] struct {
	parsed               T
	ok                   bool
	notRegular, tooLarge int
}

func newSiblings(read readSibling) *siblings {
	return &siblings{read: read, poms: map[string]*sibling[*pomDoc]{}, reqs: map[string]*sibling[*reqFile]{}}
}

// pom is the pom at rel, or false when it is not read or does not parse.
func (c *siblings) pom(rel string, s *Summary) (*pomDoc, bool) {
	if c == nil {
		return nil, false
	}
	return cached(c, c.poms, rel, s, func(src []byte) (*pomDoc, bool) {
		doc, err := parsePom(src)
		return doc, err == nil
	})
}

// requirements is the file of requirements at rel, or false when it is not
// read.
func (c *siblings) requirements(rel string, s *Summary) (*reqFile, bool) {
	if c == nil {
		return nil, false
	}
	return cached(c, c.reqs, rel, s, func(src []byte) (*reqFile, bool) { return parseRequirements(src), true })
}

func cached[T any](c *siblings, m map[string]*sibling[T], rel string, s *Summary, parse func([]byte) (T, bool)) (T, bool) {
	f, ok := m[rel]
	if !ok {
		var counted Summary
		f = &sibling[T]{}
		if src, read := c.read(rel, &counted); read {
			f.parsed, f.ok = parse(src)
		}
		f.notRegular, f.tooLarge = counted.NotRegular, counted.TooLarge
		m[rel] = f
	}
	s.NotRegular += f.notRegular
	s.TooLarge += f.tooLarge
	return f.parsed, f.ok
}

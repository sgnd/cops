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
	read  readSibling
	kind  func(rel string) fileKind // what is at rel; nil sees nothing
	kinds map[string]fileKind
	poms  map[string]*sibling[*pomDoc]
	reqs  map[string]*sibling[*reqFile]
	mvn   map[string]*mavenUser // by project folder

	goMods     map[string]bool            // the Go modules the go.mod files read name (goModules)
	goBeside   map[string]map[string]bool // the same, by the folder of the go.mod
	cargoLocks map[string]cargoLock       // by folder (cargoLock)

	// pomFiles are the files named pom.xml the walk met, read or not, in
	// order: the poms that may build another as a module.
	pomFiles []string
	builtBy  map[string][]string   // by pom, the poms of pomFiles that build it as a module; nil until worked out
	wild     []string              // the poms of pomFiles that may build any pom: modules the engine cannot place
	wildSet  map[string]bool       // the wild poms and every pom that builds one of them as a module; nil until worked out
	wildUser *mavenUser            // what the .mvn folders of the folders of wildSet change; nil when there is no wild pom
	starts   map[string]*mavenUser // by folder mvn may start in
	wrappers map[string]bool       // by project folder: whether the Maven its wrapper names is one the engine reads
}

// fileKind is what is at a path below the scan root.
type fileKind int

const (
	kindNone  fileKind = iota // nothing
	kindFile                  // a regular file, or a link to one inside the root
	kindDir                   // a folder, or a link to one inside the root
	kindOther                 // something else, or what cannot be known: a link out of the root
)

// sibling is one file, parsed, and what reading it counted.
type sibling[T any] struct {
	parsed               T
	ok                   bool
	notRegular, tooLarge int
}

func newSiblings(read readSibling) *siblings {
	return &siblings{read: read, kinds: map[string]fileKind{}, poms: map[string]*sibling[*pomDoc]{},
		reqs: map[string]*sibling[*reqFile]{}, mvn: map[string]*mavenUser{}, goMods: map[string]bool{}, goBeside: map[string]map[string]bool{}, cargoLocks: map[string]cargoLock{},
		starts: map[string]*mavenUser{}, wrappers: map[string]bool{}}
}

// kindOf is what is at rel, looked at once a scan.
func (c *siblings) kindOf(rel string) fileKind {
	if c == nil || c.kind == nil {
		return kindNone
	}
	k, ok := c.kinds[rel]
	if !ok {
		k = c.kind(rel)
		c.kinds[rel] = k
	}
	return k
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

// pomFrom is the pom at rel, parsed from src, the content the walk read, when
// the scan has not parsed it yet, so a pom the walk meets is parsed once and
// its parse is reused by mavenGraph instead of read and parsed a second time.
// What reading rel costs is the walk's to count, so none is added here.
func (c *siblings) pomFrom(rel string, src []byte) (*pomDoc, bool) {
	parse := func() *sibling[*pomDoc] {
		doc, err := parsePom(src)
		return &sibling[*pomDoc]{parsed: doc, ok: err == nil}
	}
	if c == nil {
		f := parse()
		return f.parsed, f.ok
	}
	f, ok := c.poms[rel]
	if !ok {
		f = parse()
		c.poms[rel] = f
	}
	return f.parsed, f.ok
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

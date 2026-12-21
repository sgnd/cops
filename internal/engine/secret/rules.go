package secret

import (
	_ "embed"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// defaultRules are the built-in rules, written for cops.
//
//go:embed default.toml
var defaultRules []byte

// Limits on a rule file, so a large one cannot cost a run much.
const (
	maxRuleFile   = 1 << 20 // bytes
	maxRules      = 1000
	maxPattern    = 4096 // bytes of one regex or path pattern
	maxAllowlists = 1000 // global and per rule, together
)

// ruleName is the shape of a rule id: the shape finding takes for a secret
// rule, so every id can name a finding.
var ruleName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Rules is a loaded, checked rule set.
type Rules struct {
	rules       []*rule
	global      []*allowlist
	unknownKeys int
}

// Len is the number of rules.
func (r *Rules) Len() int { return len(r.rules) }

// UnknownKeys is the number of keys of the rule file that were ignored.
func (r *Rules) UnknownKeys() int { return r.unknownKeys }

type rule struct {
	id          string
	regex       *regexp.Regexp // nil for a rule with a path only
	path        *regexp.Regexp // nil when the rule takes every path
	keywords    []string       // lower case; empty means no prefilter
	entropy     float64        // a value must have more; 0 means no check
	secretGroup int
	allowlists  []*allowlist
	needLine    bool // an allowlist of the rule reads the line of a match
	byLine      bool // a match stays in one line, see staysInLine
	generic     bool // tagged generic: its findings have low confidence
}

type target int

const (
	targetSecret target = iota
	targetMatch
	targetLine
)

type allowlist struct {
	and       bool
	commits   []string // lower case; none of them is a file of the folder
	paths     []*regexp.Regexp
	regexes   []*regexp.Regexp
	target    target
	stopwords []string // lower case
	only      []string // targetRules of a global allowlist; empty means all
}

// The TOML shapes. Fields the format has and cops does not support are
// read so that they fail the load instead of being ignored.
type fileTOML struct {
	Rules      []ruleTOML  `toml:"rules"`
	Allowlist  *allowTOML  `toml:"allowlist"`
	Allowlists []allowTOML `toml:"allowlists"`
}

type ruleTOML struct {
	ID            string           `toml:"id"`
	Description   string           `toml:"description"`
	Regex         string           `toml:"regex"`
	Path          string           `toml:"path"`
	SecretGroup   int              `toml:"secretGroup"`
	Entropy       float64          `toml:"entropy"`
	Keywords      []string         `toml:"keywords"`
	Tags          []string         `toml:"tags"`
	Allowlist     *allowTOML       `toml:"allowlist"`
	Allowlists    []allowTOML      `toml:"allowlists"`
	SkipReport    *bool            `toml:"skipReport"`
	RequiredRules []map[string]any `toml:"requiredRules"`
}

type allowTOML struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	Commits     []string `toml:"commits"`
	Paths       []string `toml:"paths"`
	Regexes     []string `toml:"regexes"`
	RegexTarget string   `toml:"regexTarget"`
	StopWords   []string `toml:"stopwords"`
	TargetRules []string `toml:"targetRules"`
}

// Load reads and checks a rule file. Its errors are fixed text and name at
// most a rule id that has the shape of a rule name; they never hold a
// pattern, a key or a line of the file.
func Load(src []byte) (*Rules, error) {
	if len(src) > maxRuleFile {
		return nil, errors.New("rule file: too large")
	}
	var f fileTOML
	md, err := toml.Decode(string(src), &f)
	if err != nil {
		// The parser's message quotes the file; only the line number is kept.
		var pe toml.ParseError
		if errors.As(err, &pe) && pe.Position.Line > 0 {
			return nil, fmt.Errorf("rule file: not valid TOML at line %d", pe.Position.Line)
		}
		return nil, errors.New("rule file: not valid TOML or a key has the wrong type")
	}
	if md.IsDefined("extend") {
		return nil, errors.New("rule file: [extend] is not supported")
	}
	if len(f.Rules) == 0 {
		return nil, errors.New("rule file: no rules")
	}
	if len(f.Rules) > maxRules {
		return nil, errors.New("rule file: too many rules")
	}
	rs := &Rules{unknownKeys: len(md.Undecoded())}
	seen := map[string]bool{}
	lists := 0
	for _, rt := range f.Rules {
		if !ruleName.MatchString(rt.ID) {
			return nil, errors.New("rule file: a rule id is not a rule name")
		}
		if seen[rt.ID] {
			return nil, fmt.Errorf("rule %s: the id is used twice", rt.ID)
		}
		seen[rt.ID] = true
		r, err := compileRule(rt)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", rt.ID, err)
		}
		if lists += len(r.allowlists); lists > maxAllowlists {
			return nil, errors.New("rule file: too many allowlists")
		}
		rs.rules = append(rs.rules, r)
	}
	globals := f.Allowlists
	if f.Allowlist != nil {
		globals = append([]allowTOML{*f.Allowlist}, globals...)
	}
	if lists += len(globals); lists > maxAllowlists {
		return nil, errors.New("rule file: too many allowlists")
	}
	for _, at := range globals {
		a, err := compileAllowlist(at)
		if err != nil {
			return nil, fmt.Errorf("global allowlist: %w", err)
		}
		for _, id := range at.TargetRules {
			if !seen[id] {
				return nil, errors.New("global allowlist: targetRules names a rule that is not in the file")
			}
		}
		a.only = slices.Clone(at.TargetRules)
		rs.global = append(rs.global, a)
	}
	for _, r := range rs.rules {
		for _, a := range r.allowlists {
			r.needLine = r.needLine || a.readsLine()
		}
		for _, a := range rs.global {
			if len(a.only) == 0 || slices.Contains(a.only, r.id) {
				r.needLine = r.needLine || a.readsLine()
			}
		}
	}
	return rs, nil
}

func compileRule(rt ruleTOML) (*rule, error) {
	switch {
	case rt.SkipReport != nil:
		return nil, errors.New("skipReport is not supported")
	case len(rt.RequiredRules) > 0:
		return nil, errors.New("requiredRules is not supported")
	case rt.Regex == "" && rt.Path == "":
		return nil, errors.New("it has neither a regex nor a path")
	case math.IsNaN(rt.Entropy) || rt.Entropy < 0 || rt.Entropy > 8:
		return nil, errors.New("entropy is not between 0 and 8")
	case rt.SecretGroup < 0:
		return nil, errors.New("secretGroup is negative")
	}
	r := &rule{id: rt.ID, entropy: rt.Entropy, secretGroup: rt.SecretGroup, generic: slices.Contains(rt.Tags, "generic")}
	var err error
	if rt.Regex != "" {
		if r.regex, err = compile(rt.Regex); err != nil {
			return nil, errors.New("the regex does not compile")
		}
		r.byLine = staysInLine(rt.Regex)
		if r.secretGroup > r.regex.NumSubexp() {
			return nil, errors.New("secretGroup is past the groups of the regex")
		}
	} else if rt.SecretGroup != 0 || rt.Entropy != 0 {
		return nil, errors.New("secretGroup or entropy is set without a regex")
	}
	if rt.Path != "" {
		if r.path, err = compile(rt.Path); err != nil {
			return nil, errors.New("the path does not compile")
		}
	}
	for _, k := range rt.Keywords {
		if k = strings.ToLower(k); k != "" && !slices.Contains(r.keywords, k) {
			r.keywords = append(r.keywords, k)
		}
	}
	lists := rt.Allowlists
	if rt.Allowlist != nil {
		lists = append([]allowTOML{*rt.Allowlist}, lists...)
	}
	for _, at := range lists {
		if len(at.TargetRules) > 0 {
			return nil, errors.New("targetRules is for a global allowlist only")
		}
		a, err := compileAllowlist(at)
		if err != nil {
			return nil, fmt.Errorf("allowlist: %w", err)
		}
		r.allowlists = append(r.allowlists, a)
	}
	return r, nil
}

func compileAllowlist(at allowTOML) (*allowlist, error) {
	a := &allowlist{}
	for _, c := range at.Commits {
		a.commits = append(a.commits, strings.ToLower(c))
	}
	switch strings.ToUpper(at.Condition) {
	case "", "OR":
	case "AND":
		a.and = true
	default:
		return nil, errors.New("condition is not OR or AND")
	}
	switch strings.ToLower(at.RegexTarget) {
	case "", "secret":
		a.target = targetSecret
	case "match":
		a.target = targetMatch
	case "line":
		a.target = targetLine
	default:
		return nil, errors.New("regexTarget is not secret, match or line")
	}
	for _, p := range at.Paths {
		re, err := compile(p)
		if err != nil {
			return nil, errors.New("a path does not compile")
		}
		a.paths = append(a.paths, re)
	}
	for _, p := range at.Regexes {
		re, err := compile(p)
		if err != nil {
			return nil, errors.New("a regex does not compile")
		}
		a.regexes = append(a.regexes, re)
	}
	for _, w := range at.StopWords {
		if w = strings.ToLower(w); w != "" {
			a.stopwords = append(a.stopwords, w)
		}
	}
	if len(a.commits) == 0 && len(a.paths) == 0 && len(a.regexes) == 0 && len(a.stopwords) == 0 {
		return nil, errors.New("it has no check")
	}
	return a, nil
}

// readsLine says whether the allowlist matches its regexes on the line.
func (a *allowlist) readsLine() bool { return a.target == targetLine && len(a.regexes) > 0 }

// compile compiles a pattern of the rule file. The regexp error quotes the
// pattern, so it is dropped.
func compile(p string) (*regexp.Regexp, error) {
	if len(p) > maxPattern {
		return nil, errors.New("pattern too long")
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, errors.New("pattern does not compile")
	}
	return re, nil
}

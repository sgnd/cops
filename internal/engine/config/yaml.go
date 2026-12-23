package config

import (
	"bytes"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// The limits of a workflow file's YAML tree.
const (
	maxDepth   = 64        // mapping and sequence levels, and brackets before parsing
	maxNodes   = 1_000_000 // nodes once every alias is expanded
	maxAnchors = 10_000    // anchors in one file

	// The scalar bytes of the tree, aliases expanded, may be at most
	// budgetFactor times the file's size, and always minByteBudget.
	budgetFactor  = 4
	minByteBudget = 1 << 20
)

// stepHook, when non-nil, is called once per unit of work by the loops that
// scan a file (commands, tooDeep, parseGitLab's token loop and the node walk),
// so a test can prove the work stays linear in the input by counting, not by a
// clock: an
// integer ratio is exact and identical on every platform and under the race
// detector, where a clock's base can fall below a coarse timer's resolution
// (#114). It is nil in production, so step inlines to a single nil check. It
// is set only by the linearity tests, which do not run in parallel.
var stepHook func()

func step() {
	if stepHook != nil {
		stepHook()
	}
}

// ykind is what a YAML node is.
type ykind int

const (
	yScalar ykind = iota + 1
	yMapping
	ySequence
	yReference // GitLab's !reference [job, key]; its items are the path
)

// ynode is a YAML node with the line it starts on. An alias is the same
// *ynode as its anchor: the tree is never copied, and size counts every
// node the alias stands for, so a walk over it is bounded by maxNodes.
type ynode struct {
	kind   ykind
	line   int
	value  string   // a scalar's text; "" for null
	keys   []string // a mapping's keys, in order, each once
	klines []int    // the line of each key
	valias []bool   // a mapping value that is an alias, by key position
	vals   []*ynode // a mapping's values, by key position
	items  []*ynode // a sequence's items
	ilines []int    // the line of each item where it is written
	ialias []bool   // an item that is an alias
	size   int      // nodes in this tree, aliases expanded
	height int      // levels in this tree, aliases expanded; 1 for a scalar
	bytes  int      // scalar bytes in this tree, aliases expanded
}

// lineOf is the line of a syntax node's token, or def.
func lineOf(n ast.Node, def int) int {
	if n == nil {
		return def
	}
	if t := n.GetToken(); t != nil && t.Position != nil {
		return t.Position.Line
	}
	return def
}

// keyLine returns the line of key in a mapping, and whether its value is
// an alias. An alias shares the anchored node, whose lines are the
// anchor's; a finding reached through it takes the line where the alias
// is used.
func (n *ynode) keyLine(key string) (int, bool) {
	if n == nil || n.kind != yMapping {
		return 0, false
	}
	for i, k := range n.keys {
		if k == key {
			return n.klines[i], n.valias[i]
		}
	}
	return 0, false
}

// get returns the value of key in a mapping, or nil.
func (n *ynode) get(key string) *ynode {
	if n == nil || n.kind != yMapping {
		return nil
	}
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

// str returns the text of a scalar, and false for anything else.
func (n *ynode) str() (string, bool) {
	if n == nil || n.kind != yScalar {
		return "", false
	}
	return n.value, true
}

// parseYAML parses one workflow file into a ynode tree, or returns
// errWorkflow. It refuses what could change the meaning of the file
// between this reader and GitHub's, and what could cost unbounded time or
// memory: see the package doc.
func parseYAML(src []byte) (n *ynode, err error) {
	if bytes.IndexByte(src, 0) >= 0 || !utf8.Valid(src) || tooDeep(src) || badLines(src) {
		return nil, errWorkflow
	}
	defer func() {
		if r := recover(); r != nil {
			n, err = nil, errWorkflow
		}
	}()
	f, perr := parser.ParseBytes(src, 0)
	if perr != nil || f == nil || len(f.Docs) != 1 || f.Docs[0] == nil || f.Docs[0].Body == nil {
		return nil, errWorkflow
	}
	return convert(f.Docs[0].Body, len(src), false)
}

// convert makes the tree of one document of a file of n bytes.
func convert(body ast.Node, n int, gitlab bool) (*ynode, error) {
	c := &converter{anchors: map[string]*ynode{}, maxBytes: max(budgetFactor*n, minByteBudget), gitlab: gitlab}
	root, err := c.node(body, 0)
	if errors.Is(err, errBudget) {
		return nil, errBudget
	}
	if err != nil {
		return nil, errWorkflow
	}
	return root, nil
}

// maxGitLabDocs is a document of inputs, the pipeline, and an empty one.
const maxGitLabDocs = 3

// parseGitLab parses one GitLab CI file. GitLab reads its files with
// Ruby's YAML, so next to what parseYAML takes it takes merge keys, the tag
// !reference, and a key given twice, whose last value counts. A file may
// start with a document of its own that holds spec, the inputs it takes.
func parseGitLab(src []byte) (n *ynode, err error) {
	if bytes.IndexByte(src, 0) >= 0 || !utf8.Valid(src) || badLines(src) {
		return nil, errWorkflow
	}
	defer func() {
		if r := recover(); r != nil {
			n, err = nil, errWorkflow
		}
	}()
	tokens := lexer.Tokenize(string(src))
	// The depth is counted on tokens: scripts are full of brackets that are
	// text, such as the colour codes of a terminal.
	depth := 0
	for _, t := range tokens {
		step()
		switch t.Type {
		case token.SequenceStartType, token.MappingStartType:
			if depth++; depth > maxDepth {
				return nil, errWorkflow
			}
		case token.SequenceEndType, token.MappingEndType:
			depth--
		}
	}
	f, perr := parser.Parse(tokens, 0, parser.AllowDuplicateMapKey())
	if perr != nil || f == nil || len(f.Docs) > maxGitLabDocs {
		return nil, errWorkflow
	}
	var docs []*ynode
	for _, d := range f.Docs {
		if d == nil || d.Body == nil {
			continue
		}
		y, err := convert(d.Body, len(src), true)
		if err != nil {
			return nil, err
		}
		docs = append(docs, y)
	}
	if len(docs) == 2 && docs[0].get("spec") != nil {
		docs = docs[1:]
	}
	if len(docs) != 1 || docs[0].kind != yMapping {
		return nil, errWorkflow
	}
	return docs[0], nil
}

// tooDeep says whether src opens more than maxDepth flow brackets at once.
// It runs before the parser, whose time grows fast with bracket depth.
// Brackets inside quotes count too: that can only refuse a file, never
// let one through.
func tooDeep(src []byte) bool {
	depth := 0
	for _, c := range src {
		step()
		switch c {
		case '[', '{':
			depth++
			if depth > maxDepth {
				return true
			}
		case ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// maxIndent is the widest indentation a line of a workflow file may have.
const maxIndent = 1024

// badLines says whether a line of src starts with a tab (YAML does not
// indent with tabs, and a parser that took it would read another tree),
// is indented past maxIndent, or starts more than maxDepth nested block
// sequences ("- - - x"). The last two bound the parser's depth, which the
// bracket check does not see.
func badLines(src []byte) bool {
	for _, l := range bytes.Split(src, []byte("\n")) {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		if l[0] == '\t' {
			return true
		}
		rest := bytes.TrimLeft(l, " ")
		if len(l)-len(rest) > maxIndent {
			return true
		}
		dashes := 0
		for len(rest) >= 2 && rest[0] == '-' && (rest[1] == ' ' || rest[1] == '\t') {
			dashes++
			if dashes > maxDepth {
				return true
			}
			rest = bytes.TrimLeft(rest[1:], " \t")
		}
	}
	return false
}

type converter struct {
	anchors  map[string]*ynode
	nodes    int // nodes made, aliases expanded
	bytes    int // scalar bytes, aliases expanded
	maxBytes int
	gitlab   bool // take merge keys, !reference and keys given twice
}

// add counts n more nodes and b more scalar bytes, and says false past a
// limit. Bytes count too: a few aliases of one long anchored scalar are
// few nodes but a lot of text for the checks to read.
func (c *converter) add(n, b int) bool {
	if n < 0 || b < 0 || c.nodes > maxNodes-n || c.bytes > c.maxBytes-b {
		c.nodes, c.bytes = maxNodes+1, c.maxBytes+1
		return false
	}
	c.nodes += n
	c.bytes += b
	return true
}

// node converts one syntax node. Every node type it does not list is
// refused.
func (c *converter) node(n ast.Node, depth int) (*ynode, error) {
	step()
	if depth > maxDepth || n == nil {
		return nil, errWorkflow
	}
	line := 0
	if t := n.GetToken(); t != nil && t.Position != nil {
		line = t.Position.Line
	}
	switch v := n.(type) {
	case *ast.StringNode:
		return c.scalar(v.Value, line)
	case *ast.LiteralNode:
		if v.Value == nil {
			return nil, errWorkflow
		}
		return c.scalar(v.Value.Value, line)
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.InfinityNode, *ast.NanNode:
		t := n.GetToken()
		if t == nil {
			return nil, errWorkflow
		}
		return c.scalar(t.Value, line)
	case *ast.NullNode:
		return c.scalar("", line)
	case *ast.MappingNode:
		return c.mapping(v.Values, line, depth)
	case *ast.MappingValueNode:
		return c.mapping([]*ast.MappingValueNode{v}, line, depth)
	case *ast.SequenceNode:
		out := &ynode{kind: ySequence, line: line, size: 1, height: 1}
		if !c.add(1, 0) {
			return nil, errBudget
		}
		for _, it := range v.Values {
			y, err := c.node(it, depth+1)
			if err != nil {
				return nil, err
			}
			_, isAlias := it.(*ast.AliasNode)
			out.items = append(out.items, y)
			out.ilines = append(out.ilines, lineOf(it, line))
			out.ialias = append(out.ialias, isAlias)
			out.size += y.size
			out.bytes += y.bytes
			out.height = max(out.height, y.height+1)
		}
		return out, nil
	case *ast.AnchorNode:
		name, ok := anchorName(v.Name)
		if !ok || len(c.anchors) >= maxAnchors {
			return nil, errWorkflow
		}
		y, err := c.node(v.Value, depth)
		if err != nil {
			return nil, err
		}
		c.anchors[name] = y // a later anchor of the same name wins, as in YAML
		return y, nil
	case *ast.AliasNode:
		name, ok := anchorName(v.Value)
		if !ok {
			return nil, errWorkflow
		}
		y, ok := c.anchors[name]
		if !ok {
			return nil, errWorkflow
		}
		if depth+y.height > maxDepth+1 || !c.add(y.size, y.bytes) {
			return nil, errBudget
		}
		return y, nil
	case *ast.TagNode:
		if !c.gitlab || v.Start == nil || v.Start.Value != "!reference" {
			return nil, errWorkflow
		}
		y, err := c.node(v.Value, depth+1)
		if err != nil {
			return nil, err
		}
		if y.kind != ySequence {
			return nil, errWorkflow
		}
		ref := *y
		ref.kind = yReference
		return &ref, nil
	}
	// Tags, merge keys, directives, complex keys and anything else.
	return nil, errWorkflow
}

func (c *converter) scalar(s string, line int) (*ynode, error) {
	if !c.add(1, len(s)) {
		return nil, errBudget
	}
	return &ynode{kind: yScalar, line: line, value: s, size: 1, height: 1, bytes: len(s)}, nil
}

// mapping converts the pairs of a mapping. A key must be a plain scalar
// (no tag, anchor, alias, merge key or complex key) and appear once.
func (c *converter) mapping(pairs []*ast.MappingValueNode, line, depth int) (*ynode, error) {
	out := &ynode{kind: yMapping, line: line, size: 1, height: 1}
	if !c.add(1, 0) {
		return nil, errBudget
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		if c.gitlab && p != nil && p.Key != nil && p.Key.IsMergeKey() {
			if err := c.merge(out, p.Value, seen, depth); err != nil {
				return nil, err
			}
			continue
		}
		if p == nil || p.Key == nil || p.Key.IsMergeKey() {
			return nil, errWorkflow
		}
		var key string
		switch k := p.Key.(type) {
		case *ast.StringNode:
			key = k.Value
		case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.NullNode:
			t := k.GetToken()
			if t == nil {
				return nil, errWorkflow
			}
			key = t.Value
		default:
			return nil, errWorkflow
		}
		if key == "<<" || seen[key] && !c.gitlab {
			return nil, errWorkflow
		}
		if seen[key] && !out.drop(key) {
			return nil, errBudget
		}
		seen[key] = true
		y, err := c.node(p.Value, depth+1)
		if err != nil {
			return nil, err
		}
		out.keys = append(out.keys, key)
		kl := line
		if t := p.Key.GetToken(); t != nil && t.Position != nil {
			kl = t.Position.Line
		}
		out.klines = append(out.klines, kl)
		_, isAlias := p.Value.(*ast.AliasNode)
		out.valias = append(out.valias, isAlias)
		out.vals = append(out.vals, y)
		out.size += y.size
		out.bytes += y.bytes
		out.height = max(out.height, y.height+1)
	}
	return out, nil
}

// merge puts the keys of a merge key's value into out. As in Ruby, they
// replace keys written before the merge key and not those after it, and in
// a list the first mapping wins.
func (c *converter) merge(out *ynode, value ast.Node, seen map[string]bool, depth int) error {
	y, err := c.node(value, depth+1)
	if err != nil {
		return err
	}
	from := []*ynode{y}
	if y.kind == ySequence {
		from = y.items
	}
	for i := len(from) - 1; i >= 0; i-- {
		m := from[i]
		if m.kind != yMapping {
			return errWorkflow
		}
		for k, key := range m.keys {
			v := m.vals[k]
			if seen[key] && !out.drop(key) {
				return errBudget
			}
			seen[key] = true
			out.keys = append(out.keys, key)
			out.klines = append(out.klines, m.klines[k])
			out.valias = append(out.valias, m.valias[k])
			out.vals = append(out.vals, v)
			out.size += v.size
			out.bytes += v.bytes
			out.height = max(out.height, v.height+1)
		}
	}
	return nil
}

// drop takes key out of a mapping. Its size is kept, as an upper bound. It
// says false for a mapping so large that looking for keys would add up.
func (n *ynode) drop(key string) bool {
	if len(n.keys) > maxEnvKeys {
		return false
	}
	if i := slices.Index(n.keys, key); i >= 0 {
		n.keys = slices.Delete(n.keys, i, i+1)
		n.klines = slices.Delete(n.klines, i, i+1)
		n.valias = slices.Delete(n.valias, i, i+1)
		n.vals = slices.Delete(n.vals, i, i+1)
	}
	return true
}

// anchorName is the name of an anchor or alias: the text of a scalar.
func anchorName(n ast.Node) (string, bool) {
	s, ok := n.(ast.ScalarNode)
	if !ok || s == nil {
		return "", false
	}
	t := s.GetToken()
	if t == nil || t.Value == "" {
		return "", false
	}
	return t.Value, true
}

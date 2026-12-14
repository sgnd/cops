package config

import (
	"bytes"
	"errors"
	"unicode/utf8"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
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

// ykind is what a YAML node is.
type ykind int

const (
	yScalar ykind = iota + 1
	yMapping
	ySequence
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
	c := &converter{anchors: map[string]*ynode{}, maxBytes: max(budgetFactor*len(src), minByteBudget)}
	root, err := c.node(f.Docs[0].Body, 0)
	if errors.Is(err, errBudget) {
		return nil, errBudget
	}
	if err != nil {
		return nil, errWorkflow
	}
	return root, nil
}

// tooDeep says whether src opens more than maxDepth flow brackets at once.
// It runs before the parser, whose time grows fast with bracket depth.
// Brackets inside quotes count too: that can only refuse a file, never
// let one through.
func tooDeep(src []byte) bool {
	depth := 0
	for _, c := range src {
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
		if key == "<<" || seen[key] {
			return nil, errWorkflow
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

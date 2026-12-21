package cli

import (
	"strings"

	"github.com/sgnd/cops/internal/out"
)

// synonyms are plain words people type; each maps to the table's word. They
// are not aliases of retired names.
var synonyms = map[string]string{"scan": "check", "ls": "list", "rm": "remove"}

type node struct {
	kids  map[string]*node
	order []string
	leaf  *Leaf
}

func newNode() *node { return &node{kids: map[string]*node{}} }

// root is the command tree, built once from the table.
var root = buildTree(Leaves())

func buildTree(leaves []Leaf) *node {
	r := newNode()
	for i := range leaves {
		n := r
		for _, w := range leaves[i].Path {
			c, ok := n.kids[w]
			if !ok {
				c = newNode()
				n.kids[w] = c
				n.order = append(n.order, w)
			}
			n = c
		}
		n.leaf = &leaves[i]
	}
	return r
}

// child returns the table's word for word, and the node it leads to.
func (n *node) child(word string) (string, *node) {
	if c, ok := n.kids[word]; ok {
		return word, c
	}
	w := synonyms[word]
	return w, n.kids[w]
}

// descend follows args word by word while they name a command. It stops at
// a leaf, at a flag, or at a word that is not a child. consumed is the
// number of words used; words holds the table's spelling of them.
func (n *node) descend(args []string) (at *node, consumed int, words []string) {
	at = n
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		w, c := at.child(a)
		if c == nil {
			break
		}
		words = append(words, w)
		consumed++
		at = c
		if at.leaf != nil {
			break
		}
	}
	return at, consumed, words
}

// resolve finds the command the words name. rest is what follows it: the
// NAME and the flags. words are the table's words it reached, also on an
// error, so a caller can name the command without repeating what was typed.
func (r router) resolve(args []string) (leaf Leaf, rest, words []string, err *out.Error) {
	at, used, words := r.tree.descend(args)
	if at.leaf != nil {
		return *at.leaf, args[used:], words, nil
	}
	return Leaf{}, nil, words, r.stopped(at, args[used:], words)
}

// stopped is the usage error for words that end before a leaf at n. next
// is what follows the words found. It offers only the words that lead to a
// built command, and never repeats a word that is not in the table: that
// word may be a secret typed in the wrong place.
func (r router) stopped(n *node, next, words []string) *out.Error {
	at := strings.TrimSpace("cops " + strings.Join(words, " "))
	unknown := len(next) > 0 && !strings.HasPrefix(next[0], "-")
	choices := "choose one of " + strings.Join(r.shown(n), ", ")
	if len(r.shown(n)) == 0 {
		choices = "the commands under it are not built yet"
	}
	if unknown {
		return out.Usage("unknown command: no such word after %q; %s", at, choices)
	}
	return out.Usage("incomplete command %q: %s", at, choices)
}

// Resolve finds the command the words name in the command table. rest is
// what follows it: the NAME and the flags. A word that is not in the table,
// or a path that stops before a verb, is a usage error.
func Resolve(args []string) (leaf Leaf, rest []string, err *out.Error) {
	leaf, rest, _, err = tableRouter.resolve(args)
	return leaf, rest, err
}

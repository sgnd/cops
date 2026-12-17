// Package githistory reads every version of every file in the history of a
// git repository. It reads the .git folder itself: it starts no program, so
// no setting or hook of the repository runs, and it writes nothing.
//
// Read are loose objects and pack files (index version 2) with SHA-1 names.
// The history is every commit that HEAD, a branch, a remote branch, a tag or
// the stash reaches. A repository with SHA-256 names or reftable refs is
// refused.
//
// Not read, so a secret there is not seen: commits only the reflog still
// knows, the text of commits and tags, submodules, and links.
//
// The repository may be hostile. Everything is opened under the .git folder
// and no link leads out of it; a list of other object folders (alternates)
// is not followed. A .git file is followed only to a worktree that points
// back at it. Every object is checked against its name. Sizes, depths and
// the number of entries are bounded, and ctx is looked at for every object.
package githistory

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"hash/maphash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The limits. A repository past one of them fails; its history is never
// taken as read.
const (
	maxObject = 64 << 20 // bytes of an object that is read whole
	maxDepth  = 256      // folders inside folders
	maxSmall  = 64 << 20 // bytes of packed-refs and the like
	maxPath   = 4096     // bytes of a path
)

// maxEntries bounds the files and folders, each counted once per version and
// path, and the commits. A test sets it lower.
var maxEntries = 10_000_000

// The errors are fixed text: no path, no content.
var (
	ErrNone     = errors.New("git history: the folder has no .git")
	ErrFormat   = errors.New("git history: the repository uses a format that is not read yet")
	ErrPlace    = errors.New("git history: the .git file does not lead to a worktree of this folder")
	ErrDamaged  = errors.New("git history: the repository is damaged")
	ErrTooLarge = errors.New("git history: the repository is larger than cops reads")

	errMissing = errors.New("git history: an object is missing")
)

type hash [20]byte

// Version is one version of a file, given once for each path it had.
type Version struct {
	Path   string // relative to the top of the repository, with forward slashes
	Commit string // a commit that has it, none of whose parents were read before without it

	ctx  context.Context // of the Each that gave it
	repo *Repo
	id   hash
}

// Stats say what was read and what could not be.
type Stats struct {
	Commits int
	Missing int // objects that are not here, as in a shallow or partial clone
	Links   int // links and submodules, not read
	Tagged  int // files a tag names by itself, with no path to check them by, not read
}

// Repo is an open repository.
type Repo struct {
	common *os.Root // the .git folder with the objects
	own    *os.Root // the folder with HEAD; another one in a worktree
	packs  []*pack
	cache  cache
}

// Open opens the repository whose top folder is root.
func Open(root string) (*Repo, error) {
	dotgit := filepath.Join(root, ".git")
	info, err := os.Lstat(dotgit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNone
	case err != nil:
		return nil, ErrPlace
	}
	own, common := dotgit, dotgit
	if info.Mode().IsRegular() {
		if own, common, err = worktree(dotgit, info); err != nil {
			return nil, err
		}
	} else if !info.IsDir() {
		return nil, ErrPlace
	}
	r := &Repo{}
	if r.common, err = os.OpenRoot(common); err != nil {
		return nil, ErrPlace
	}
	if r.own, err = os.OpenRoot(own); err != nil {
		r.Close()
		return nil, ErrPlace
	}
	if _, err := r.common.Lstat("reftable"); err == nil {
		r.Close()
		return nil, ErrFormat
	}
	if err := r.openPacks(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// worktree follows the .git file of a worktree to its own folder and the
// one it shares. A repository can write any path in that file, so the
// folder must name this .git file back, as git writes it.
func worktree(dotgit string, info fs.FileInfo) (own, common string, err error) {
	if info.Size() > 4096 {
		return "", "", ErrPlace
	}
	b, err := os.ReadFile(dotgit)
	if err != nil {
		return "", "", ErrPlace
	}
	own, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
	if !ok {
		return "", "", ErrPlace
	}
	if !filepath.IsAbs(own) {
		own = filepath.Join(filepath.Dir(dotgit), own)
	}
	line := func(name string) (string, bool) {
		p := filepath.Join(own, name)
		i, err := os.Lstat(p)
		if err != nil || !i.Mode().IsRegular() || i.Size() > 4096 {
			return "", false
		}
		b, err := os.ReadFile(p)
		s := strings.TrimSpace(string(b))
		if err != nil || s == "" {
			return "", false
		}
		if !filepath.IsAbs(s) {
			s = filepath.Join(own, s)
		}
		return s, true
	}
	back, ok1 := line("gitdir")
	common, ok2 := line("commondir")
	if !ok1 || !ok2 {
		return "", "", ErrPlace
	}
	there, err := os.Lstat(back)
	if err != nil || !os.SameFile(info, there) {
		return "", "", ErrPlace
	}
	// And it must be one of the worktrees of the repository it shares: a
	// folder made up for this could name any other repository.
	a, err1 := os.Stat(filepath.Dir(own))
	b1, err2 := os.Stat(filepath.Join(common, "worktrees"))
	if err1 != nil || err2 != nil || !os.SameFile(a, b1) {
		return "", "", ErrPlace
	}
	return own, common, nil
}

// Close closes the files.
func (r *Repo) Close() {
	for _, p := range r.packs {
		p.f.Close()
	}
	for _, o := range []*os.Root{r.common, r.own} {
		if o != nil {
			o.Close()
		}
	}
}

// small reads a small file under o; a missing one is nil.
func small(o *os.Root, name string) ([]byte, error) {
	info, err := o.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrDamaged
	}
	if info.Size() > maxSmall {
		return nil, ErrTooLarge
	}
	f, err := o.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrDamaged
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSmall+1))
	if err != nil {
		return nil, ErrDamaged
	}
	if len(b) > maxSmall {
		return nil, ErrTooLarge
	}
	return b, nil
}

// parseHash reads a name in hex. A SHA-256 name is ErrFormat.
func parseHash(s string) (hash, error) {
	var h hash
	if len(s) == 64 {
		return h, ErrFormat
	}
	if len(s) != 40 {
		return h, ErrDamaged
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, ErrDamaged
	}
	return h, nil
}

// tips are the objects the refs name: HEAD first, then the rest by the name
// of the ref.
func (r *Repo) tips(ctx context.Context) ([]hash, error) {
	refs := map[string]string{}
	packed, err := small(r.common, "packed-refs")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(packed)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '^' {
			continue
		}
		id, name, ok := strings.Cut(line, " ")
		if !ok {
			return nil, ErrDamaged
		}
		refs[name] = id
	}
	for _, o := range []*os.Root{r.common, r.own} {
		err := fs.WalkDir(o.FS(), "refs", func(p string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return ErrDamaged
			}
			// Git gives no ref such a name; a system may leave such a file.
			if d.IsDir() || strings.HasSuffix(p, ".lock") || strings.HasPrefix(d.Name(), ".") {
				return nil
			}
			b, err := small(o, filepath.FromSlash(p))
			if err != nil {
				return err
			}
			if s := strings.TrimSpace(string(b)); s != "" {
				refs[p] = s
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	head, err := small(r.own, "HEAD")
	if err != nil {
		return nil, err
	}
	first := strings.TrimSpace(string(head))
	if name, ok := strings.CutPrefix(first, "ref: "); ok {
		first = refs[strings.TrimSpace(name)] // not there before the first commit
	}
	ids := []string{first}
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		ids = append(ids, refs[n])
	}
	// Another worktree may stand on a commit no branch has.
	trees, err := fs.ReadDir(r.common.FS(), "worktrees")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, ErrDamaged
	}
	for _, d := range trees {
		if !d.IsDir() {
			continue
		}
		b, err := small(r.common, filepath.Join("worktrees", d.Name(), "HEAD"))
		if err != nil {
			return nil, err
		}
		ids = append(ids, strings.TrimSpace(string(b)))
	}
	// The stash keeps its older entries in its log.
	log, err := small(r.common, filepath.Join("logs", "refs", "stash"))
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(log)) {
		if f := strings.SplitN(line, " ", 3); len(f) == 3 {
			ids = append(ids, f[1])
		}
	}
	var out []hash
	for _, id := range ids {
		if id == "" || strings.HasPrefix(id, "ref: ") {
			continue // the ref it names is in the list too
		}
		h, err := parseHash(id)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

type commit struct {
	id, tree hash
}

// commits lists the commits the tips reach, parents before children, and
// the trees and files a tag names by itself.
func (r *Repo) commits(ctx context.Context, st *Stats) (list []commit, err error) {
	tips, err := r.tips(ctx)
	if err != nil {
		return nil, err
	}
	shallow := map[hash]bool{}
	b, err := small(r.common, "shallow")
	if err != nil {
		return nil, err
	}
	for _, s := range strings.Fields(string(b)) {
		h, err := parseHash(s)
		if err != nil {
			return nil, err
		}
		shallow[h] = true
	}
	type step struct {
		id   hash
		done *commit // set when the parents are in the list
	}
	seen := map[hash]bool{}
	var stack []step
	for _, t := range slices.Backward(tips) {
		stack = append(stack, step{id: t})
	}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(stack) > maxEntries {
			return nil, ErrTooLarge
		}
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if s.done != nil {
			list = append(list, *s.done)
			continue
		}
		if seen[s.id] {
			continue
		}
		seen[s.id] = true
		if len(seen) > maxEntries {
			return nil, ErrTooLarge
		}
		kind, data, err := r.object(ctx, s.id)
		if errors.Is(err, errMissing) {
			st.Missing++
			continue
		}
		if err != nil {
			return nil, err
		}
		switch kind {
		case kindTag:
			h, err := parseHash(field(data, "object"))
			if err != nil {
				return nil, err
			}
			stack = append(stack, step{id: h})
		case kindTree:
			list = append(list, commit{s.id, s.id}) // a tag on a tree
		case kindBlob:
			st.Tagged++
		case kindCommit:
			c := &commit{id: s.id}
			if c.tree, err = parseHash(field(data, "tree")); err != nil {
				return nil, err
			}
			stack = append(stack, step{done: c})
			if shallow[s.id] {
				if field(data, "parent") != "" {
					st.Missing++
				}
				continue
			}
			for _, p := range slices.Backward(parents(data)) {
				h, err := parseHash(p)
				if err != nil {
					return nil, err
				}
				stack = append(stack, step{id: h})
			}
		}
	}
	return list, nil
}

// field is the value of the first header called name.
func field(data []byte, name string) string {
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	for line := range bytes.Lines(head) {
		if v, ok := bytes.CutPrefix(line, []byte(name+" ")); ok {
			return string(bytes.TrimSpace(v))
		}
	}
	return ""
}

func parents(data []byte) []string {
	var out []string
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	for line := range bytes.Lines(head) {
		if v, ok := bytes.CutPrefix(line, []byte("parent ")); ok {
			out = append(out, string(bytes.TrimSpace(v)))
		}
	}
	return out
}

// entry is an object at a path. The path is kept as a hash: it only has to
// tell paths apart for one object, and a history has many.
type entry struct {
	id   hash
	path uint64
}

type walk struct {
	ctx  context.Context
	repo *Repo
	seed maphash.Seed
	seen map[entry]bool
	st   *Stats
	fn   func(Version) error
}

// Each calls fn for every version of every file, older commits first. A
// version that stays at its path through many commits is given once.
func (r *Repo) Each(ctx context.Context, fn func(Version) error) (Stats, error) {
	var st Stats
	list, err := r.commits(ctx, &st)
	if err != nil {
		return st, err
	}
	w := &walk{ctx: ctx, repo: r, seed: maphash.MakeSeed(), seen: map[entry]bool{}, st: &st, fn: fn}
	for _, c := range list {
		st.Commits++
		if err := w.tree(entry{c.tree, 0}, "", hex.EncodeToString(c.id[:]), 0); err != nil {
			return st, err
		}
	}
	return st, nil
}

// first says whether e was not seen before.
func (w *walk) first(e entry) (bool, error) {
	if w.seen[e] {
		return false, nil
	}
	if len(w.seen) >= maxEntries {
		return false, ErrTooLarge
	}
	w.seen[e] = true
	return true, nil
}

func (w *walk) tree(e entry, dir, commit string, depth int) error {
	if ok, err := w.first(e); !ok {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		return ErrTooLarge
	}
	kind, data, err := w.repo.object(w.ctx, e.id)
	if errors.Is(err, errMissing) {
		w.st.Missing++
		return nil
	}
	if err != nil {
		return err
	}
	if kind != kindTree {
		return ErrDamaged
	}
	for len(data) > 0 {
		mode, rest, ok1 := bytes.Cut(data, []byte(" "))
		name, rest, ok2 := bytes.Cut(rest, []byte{0})
		if !ok1 || !ok2 || len(rest) < len(hash{}) || !goodName(name) {
			return ErrDamaged
		}
		if len(dir)+len(name) > maxPath {
			return ErrTooLarge
		}
		child := entry{id: hash(rest[:20]), path: w.pathHash(e.path, name)}
		data = rest[20:]
		switch string(mode) {
		case "40000", "040000":
			if w.seen[child] {
				continue
			}
			if err := w.tree(child, dir+string(name)+"/", commit, depth+1); err != nil {
				return err
			}
		case "120000", "160000":
			if ok, err := w.first(child); err != nil {
				return err
			} else if ok {
				w.st.Links++
			}
		default:
			ok, err := w.first(child)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := w.ctx.Err(); err != nil {
				return err
			}
			err = w.fn(Version{Path: dir + string(name), Commit: commit, ctx: w.ctx, repo: w.repo, id: child.id})
			if errors.Is(err, errMissing) {
				w.st.Missing++
				continue
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *walk) pathHash(dir uint64, name []byte) uint64 {
	var h maphash.Hash
	h.SetSeed(w.seed)
	maphash.WriteComparable(&h, dir)
	h.Write(name)
	return h.Sum64()
}

func goodName(b []byte) bool {
	s := string(b)
	return s != "" && s != "." && s != ".." && !strings.Contains(s, "/")
}

// Read returns the content of the file when it is at most max bytes. When it
// is larger it returns false and the first bytes, at most head, or none when
// they cannot be had within the limits. The content may be shared:
// do not change it. An error must be handed back to Each.
func (v Version) Read(max int64, head int) ([]byte, bool, error) {
	max = min(max, maxObject)
	kind, size, data, err := v.repo.read(v.ctx, v.id, max, head)
	if errors.Is(err, ErrTooLarge) {
		return nil, false, nil // it, or what it is built from
	}
	if err != nil {
		return nil, false, err
	}
	if kind != kindBlob {
		return nil, false, ErrDamaged
	}
	return data, size <= max, nil
}

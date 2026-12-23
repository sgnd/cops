package githistory

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/maphash"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Repositories no git program makes.

func deflate(b []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

func nameOf(kind string, data []byte) hash {
	return sha1.Sum(append([]byte(fmt.Sprintf("%s %d\x00", kind, len(data))), data...))
}

// put writes a loose object and returns its name.
func put(t testing.TB, dir, kind string, data []byte) hash {
	t.Helper()
	h := nameOf(kind, data)
	s := hex.EncodeToString(h[:])
	write(t, dir, ".git/objects/"+s[:2]+"/"+s[2:], string(deflate(append([]byte(fmt.Sprintf("%s %d\x00", kind, len(data))), data...))))
	return h
}

func entryOf(mode, name string, h hash) []byte {
	return append([]byte(mode+" "+name+"\x00"), h[:]...)
}

func commitOf(tree hash, parents ...hash) []byte {
	var s strings.Builder
	s.WriteString("tree " + hex.EncodeToString(tree[:]) + "\n")
	for _, p := range parents {
		s.WriteString("parent " + hex.EncodeToString(p[:]) + "\n")
	}
	return []byte(s.String() + "author a <a@example.invalid> 0 +0000\n\nparent of nothing\n")
}

func made(t testing.TB) string {
	dir := t.TempDir()
	write(t, dir, ".git/HEAD", "ref: refs/heads/main\n")
	return dir
}

func point(t testing.TB, dir string, h hash) {
	write(t, dir, ".git/refs/heads/main", hex.EncodeToString(h[:])+"\n")
}

func ignore(Version, []byte) {}

func TestDamagedObjectsAreRefused(t *testing.T) {
	blob := func(dir string) hash { return put(t, dir, "blob", []byte("x")) }
	long := strings.Repeat("n", 3000)
	for name, c := range map[string]struct {
		tree func(dir string) []byte
		want error
	}{
		"a name that leads up":   {func(d string) []byte { return entryOf("100644", "..", blob(d)) }, ErrDamaged},
		"a name that is a path":  {func(d string) []byte { return entryOf("100644", "a/b", blob(d)) }, ErrDamaged},
		"no name":                {func(d string) []byte { return entryOf("100644", "", blob(d)) }, ErrDamaged},
		"a short entry":          {func(d string) []byte { return entryOf("100644", "f", blob(d))[:20] }, ErrDamaged},
		"a file called a folder": {func(d string) []byte { return entryOf("40000", "f", blob(d)) }, ErrDamaged},
		"a folder called a file": {func(d string) []byte { return entryOf("100644", "f", put(t, d, "tree", nil)) }, ErrDamaged},
		"a long path": {func(d string) []byte {
			return entryOf("40000", long, put(t, d, "tree", entryOf("100644", long, blob(d))))
		}, ErrTooLarge},
	} {
		dir := made(t)
		point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", c.tree(dir)))))
		if _, err := tryEach(dir, ignore); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}

	// An object under the name of another.
	dir := made(t)
	h := blob(dir)
	s := hex.EncodeToString(h[:])
	write(t, dir, ".git/objects/"+s[:2]+"/"+s[2:], string(deflate([]byte("blob 1\x00y"))))
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("100644", "f", h)))))
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrDamaged) {
		t.Errorf("a wrong content: %v", err)
	}
	for _, raw := range []string{"blob 2\x00y", "blob 0\x00y", "blob -1\x00y", "blub 1\x00y", "blob 1", "blob 99999999999999999999\x00y"} {
		write(t, dir, ".git/objects/"+s[:2]+"/"+s[2:], string(deflate([]byte(raw))))
		if _, err := tryEach(dir, ignore); !errors.Is(err, ErrDamaged) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// A few small objects that stand for more files than there is time for.
func TestAFolderBombEnds(t *testing.T) {
	old := maxEntries
	maxEntries = 5_000
	defer func() { maxEntries = old }()
	dir := made(t)
	kind, mode := put(t, dir, "blob", []byte("x")), "100644"
	for range 12 {
		var b []byte
		for i := range 10 {
			b = append(b, entryOf(mode, fmt.Sprint(i), kind)...)
		}
		kind, mode = put(t, dir, "tree", b), "40000"
	}
	point(t, dir, put(t, dir, "commit", commitOf(kind)))
	within(t, "the bomb", func() {
		if _, err := tryEach(dir, ignore); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%v, want ErrTooLarge", err)
		}
	})
}

func TestDeepFoldersEnd(t *testing.T) {
	dir := made(t)
	h := put(t, dir, "tree", nil)
	for range maxDepth + 2 {
		h = put(t, dir, "tree", entryOf("40000", "d", h))
	}
	point(t, dir, put(t, dir, "commit", commitOf(h)))
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v", err)
	}
}

// Large folders inside each other may not all be held.
func TestLargeNestedFoldersEnd(t *testing.T) {
	dir := made(t)
	h, mode := put(t, dir, "blob", []byte("x")), "100644"
	for range 4 {
		h, mode = put(t, dir, "tree", append(entryOf(mode, "d", h), make([]byte, 40<<20)...)), "40000"
	}
	point(t, dir, put(t, dir, "commit", commitOf(h)))
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v", err)
	}
}

// Folders beside each other are not held together.
func TestFoldersBesideEachOtherAreRead(t *testing.T) {
	old := maxHeld
	maxHeld = 1000
	defer func() { maxHeld = old }()
	dir := made(t)
	var top []byte
	for i := range 20 {
		b := put(t, dir, "blob", []byte{byte(i)})
		top = append(top, entryOf("40000", fmt.Sprint(i), put(t, dir, "tree", entryOf("100644", strings.Repeat("n", 100), b)))...)
	}
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", top))))
	if _, err := tryEach(dir, ignore); err != nil {
		t.Error(err)
	}
}

// An index that says it is far larger than its objects is not read in.
func TestAHugeIndexIsNotReadIn(t *testing.T) {
	dir := made(t)
	h := nameOf("blob", []byte("x"))
	writePack(t, dir, []packed{{name: h, kind: kindBlob, data: []byte("x")}})
	fileIn(t, dir, h)
	if _, err := tryEach(dir, ignore); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, ".git", "objects", "pack", "pack-x.idx"), 400<<20); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrDamaged) {
		t.Errorf("%v", err)
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 50<<20 {
		t.Errorf("%d bytes were taken", n)
	}
}

// Commits that each name very many parents.
func TestManyParentsEnd(t *testing.T) {
	old := maxEntries
	maxEntries = 20_000
	defer func() { maxEntries = old }()
	dir := made(t)
	tree := put(t, dir, "tree", nil)
	root := put(t, dir, "commit", commitOf(tree))
	head := put(t, dir, "commit", commitOf(tree, slices.Repeat([]hash{root}, 30_000)...))
	point(t, dir, head)
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v", err)
	}
}

// A small file that unpacks to more than cops reads.
func TestABombInAnObjectIsNotUnpacked(t *testing.T) {
	dir := made(t)
	h := put(t, dir, "blob", make([]byte, maxObject+10))
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("100644", "f", h)))))
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Each(context.Background(), nil, func(v Version) error {
		b, ok, err := v.Read(1<<40, 5)
		if ok || len(b) != 5 {
			t.Errorf("read %d bytes, whole %v", len(b), ok)
		}
		return err
	}); err != nil {
		t.Error(err)
	}
	// The same size for a folder fails.
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", make([]byte, maxObject+10)))))
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a folder: %v", err)
	}
}

// packed is an object as a pack has it.
type packed struct {
	name hash
	kind int
	base hash // of a delta by name
	back int  // of a delta by offset: how many objects back
	data []byte
}

func sizeHead(kind, n int) []byte {
	c := byte(kind<<4 | n&15)
	n >>= 4
	var b []byte
	for n > 0 {
		b = append(b, c|0x80)
		c = byte(n & 0x7f)
		n >>= 7
	}
	return append(b, c)
}

func vint(n int) []byte {
	var b []byte
	for n >= 0x80 {
		b = append(b, byte(n)|0x80)
		n >>= 7
	}
	return append(b, byte(n))
}

// writePack writes a pack and its index into dir. The objects must not
// share a name.
func writePack(t testing.TB, dir string, objs []packed) {
	t.Helper()
	p := []byte("PACK\x00\x00\x00\x02")
	p = binary.BigEndian.AppendUint32(p, uint32(len(objs)))
	at := make([]int, len(objs))
	for i, o := range objs {
		at[i] = len(p)
		p = append(p, sizeHead(o.kind, len(o.data))...)
		switch o.kind {
		case kindRefDelta:
			p = append(p, o.base[:]...)
		case kindOfsDelta:
			n := at[i] - at[i-o.back]
			b := []byte{byte(n & 0x7f)}
			for n >>= 7; n > 0; n >>= 7 {
				n--
				b = append([]byte{byte(n&0x7f) | 0x80}, b...)
			}
			p = append(p, b...)
		}
		p = append(p, deflate(o.data)...)
	}
	sum := sha1.Sum(p)
	p = append(p, sum[:]...)
	order := make([]int, len(objs))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return bytes.Compare(objs[a].name[:], objs[b].name[:]) })
	x := []byte("\xfftOc\x00\x00\x00\x02")
	for b := range 256 {
		n := 0
		for _, o := range objs {
			if int(o.name[0]) <= b {
				n++
			}
		}
		x = binary.BigEndian.AppendUint32(x, uint32(n))
	}
	for _, i := range order {
		x = append(x, objs[i].name[:]...)
	}
	x = append(x, make([]byte, 4*len(objs))...)
	for _, i := range order {
		x = binary.BigEndian.AppendUint32(x, uint32(at[i]))
	}
	x = append(append(x, sum[:]...), make([]byte, 20)...)
	write(t, dir, ".git/objects/pack/pack-x.pack", string(p))
	write(t, dir, ".git/objects/pack/pack-x.idx", string(x))
}

// fileIn makes a commit with one file f of that name, loose.
func fileIn(t testing.TB, dir string, h hash) {
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("100644", "f", h)))))
}

// A file is read under every mode that can hide it.
func TestTheModeDoesNotHideAFile(t *testing.T) {
	for _, mode := range []string{"120000", "160000", "100600", "0", "0160000"} {
		dir := made(t)
		h := put(t, dir, "blob", []byte("x"))
		point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf(mode, "f", h)))))
		if got, _ := each(t, dir); len(got["f"]) != 1 {
			t.Errorf("mode %s: %v", mode, got)
		}
	}
	// A commit of this repository under that mode is a submodule.
	dir := made(t)
	c := put(t, dir, "commit", commitOf(put(t, dir, "tree", nil)))
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("160000", "m", c)))))
	if got, st := each(t, dir); len(got) != 0 || st.Submodules != 1 {
		t.Errorf("%v %+v", got, st)
	}
}

// A false copy of an object, found first, does not pass for a large file.
func TestAFalseLargeCopyDoesNotHideAnObject(t *testing.T) {
	for _, where := range []string{"loose", "packed"} {
		dir := made(t)
		h := put(t, dir, "blob", []byte("the real one"))
		fileIn(t, dir, h)
		fake := make([]byte, 5000)
		if where == "packed" {
			writePack(t, dir, []packed{{name: h, kind: kindBlob, data: fake}})
		} else {
			s := hex.EncodeToString(h[:])
			write(t, dir, ".git/objects/"+s[:2]+"/"+s[2:], string(deflate(append([]byte("blob 5000\x00"), fake...))))
		}
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Each(context.Background(), nil, func(v Version) error {
			_, _, err := v.Read(1000, 100)
			return err
		})
		if !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", where, err)
		}
		r.Close()
	}
}

// A path named as a file once is still read as a folder, and the other way.
func TestAFileDoesNotHideAFolder(t *testing.T) {
	dir := made(t)
	h := put(t, dir, "tree", entryOf("100644", "in.txt", put(t, dir, "blob", []byte("x"))))
	one := put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("100644", "d", h))))
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("40000", "d", h)), one)))
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var paths []string
	if _, err := r.Each(context.Background(), nil, func(v Version) error { paths = append(paths, v.Path); return nil }); err != nil || !slices.Equal(paths, []string{"d", "d/in.txt"}) {
		t.Errorf("%v, %v", paths, err)
	}
}

// Refs that git and cops could take for different commits are refused.
func TestRefsWithTwoMeaningsAreRefused(t *testing.T) {
	for _, what := range []string{"a name twice", "a worktree that is a link"} {
		dir := made(t)
		a := put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("100644", "f", put(t, dir, "blob", []byte("x"))))))
		b := put(t, dir, "commit", commitOf(put(t, dir, "tree", nil)))
		point(t, dir, b)
		if what == "a name twice" {
			write(t, dir, ".git/packed-refs", hex.EncodeToString(a[:])+" refs/heads/w\n"+hex.EncodeToString(b[:])+" refs/heads/w\n")
		} else {
			write(t, dir, ".git/other/HEAD", hex.EncodeToString(a[:])+"\n")
			write(t, dir, ".git/worktrees/.DS_Store", "")
			if err := os.Symlink("../other", filepath.Join(dir, ".git", "worktrees", "w")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tryEach(dir, ignore); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// An entry that stays, as a submodule does, is looked up once, not once per
// occurrence. A tree of 200,000 identical submodule entries must resolve the
// submodule object a single time; a count through the read seam proves it,
// where a wall-clock limit flaked under the race detector (#114).
func TestASubmoduleIsLookedUpOnce(t *testing.T) {
	dir := made(t)
	big := bytes.Repeat(entryOf("160000", "m", hash{1}), 200_000)
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", big))))
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var lookups int
	r.probe = func(id hash) {
		if id == (hash{1}) {
			lookups++
		}
	}
	st, err := r.Each(context.Background(), nil, func(Version) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if lookups != 1 {
		t.Errorf("submodule looked up %d times, want 1", lookups)
	}
	if st.Submodules != 1 {
		t.Errorf("%+v", st)
	}
}

// Naming a folder or a file as a submodule once does not hide it later.
func TestASubmoduleDoesNotHideWhatIsUnderItsName(t *testing.T) {
	for _, order := range [][]string{{"160000", ""}, {"", "160000"}} {
		for _, c := range []struct {
			name, mode string
			missing    int
		}{{"a folder", "40000", 0}, {"a missing folder", "40000", 1}, {"a missing file", "100644", 1}} {
			dir := made(t)
			h := hash{9}
			if c.missing == 0 {
				h = put(t, dir, "tree", entryOf("100644", "in.txt", put(t, dir, "blob", []byte("x"))))
			}
			var last []hash
			for _, mode := range order {
				if mode == "" {
					mode = c.mode
				}
				last = []hash{put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf(mode, "d", h)), last...))}
			}
			point(t, dir, last[0])
			got, st := each(t, dir)
			if st.Missing != c.missing || len(got["d/in.txt"]) != 1-c.missing {
				t.Errorf("%s, %v: %v %+v", c.name, order, got, st)
			}
		}
	}
}

// A folder of very many submodules stops when the run does.
func TestALargeFolderStops(t *testing.T) {
	dir := made(t)
	var big []byte
	for i := range 50_000 {
		big = append(big, entryOf("160000", fmt.Sprint(i), hash{1})...)
	}
	tree := put(t, dir, "tree", big)
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := &countdown{Context: context.Background(), left: 10}
	w := &walk{ctx: ctx, repo: r, seen: map[entry]bool{}, st: &Stats{}}
	w.seed = maphash.MakeSeed()
	if err := w.tree(entry{id: tree}, "", "", 0); !errors.Is(err, context.Canceled) || w.st.Submodules > 10 {
		t.Errorf("%d looked up, %v", w.st.Submodules, err)
	}
}

// countdown is a context that is canceled after it was looked at a few times.
type countdown struct {
	context.Context
	left int
}

func (c *countdown) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// What cannot be read under the mode of a submodule is not taken for one.
func TestAnObjectThatIsNoSubmoduleIsNotQuiet(t *testing.T) {
	dir := made(t)
	h := put(t, dir, "blob", []byte("x"))
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("160000", "f", h)))))
	s := hex.EncodeToString(h[:])
	write(t, dir, ".git/objects/"+s[:2]+"/"+s[2:], "broken")
	if _, err := tryEach(dir, ignore); !errors.Is(err, ErrDamaged) {
		t.Errorf("damaged: %v", err)
	}

	// Too large to build: given, and not read.
	dir = made(t)
	base := nameOf("blob", []byte("x"))
	writePack(t, dir, []packed{{name: base, kind: kindBlob, data: []byte("x")}, {name: hash{1}, kind: kindRefDelta, base: base, data: append(vint(1), vint(maxObject+1)...)}})
	point(t, dir, put(t, dir, "commit", commitOf(put(t, dir, "tree", entryOf("160000", "f", hash{1})))))
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	given := 0
	st, err := r.Each(context.Background(), nil, func(v Version) error {
		given++
		_, ok, err := v.Read(100, 10)
		if ok {
			t.Error("read")
		}
		return err
	})
	if err != nil || given != 1 || st.Submodules != 0 {
		t.Errorf("too large: %d given, %+v, %v", given, st, err)
	}
}

// Deltas that stand on each other in a circle.
func TestDeltasInACircleEnd(t *testing.T) {
	a, b := hash{1}, hash{2}
	dir := made(t)
	d := append(append(vint(1), vint(1)...), 1, 'x')
	writePack(t, dir, []packed{{name: a, kind: kindRefDelta, base: b, data: d}, {name: b, kind: kindRefDelta, base: a, data: d}})
	// Too large to build: the file is not read, and counted so.
	fileIn(t, dir, a)
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	within(t, "the circle", func() {
		_, err := r.Each(context.Background(), nil, func(v Version) error {
			_, ok, err := v.Read(100, 10)
			if ok {
				t.Error("read")
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	})
}

// A long chain of deltas, each making a large object from the one before,
// stops when the run does.
func TestALongChainOfLargeObjectsStops(t *testing.T) {
	const size = 32 << 20
	dir := made(t)

	// One copy command is of 32<<16 bytes, 2 MiB.
	copyAll := append(append(vint(size), vint(size)...), bytes.Repeat([]byte{0x80 | 0x40, 32}, 16)...)
	objs := []packed{{name: hash{0, 1}, kind: kindBlob, data: make([]byte, size)}}
	for i := range 3000 {
		objs = append(objs, packed{name: hash{1, byte(i >> 8), byte(i)}, kind: kindOfsDelta, back: 1, data: copyAll})
	}
	writePack(t, dir, objs)
	fileIn(t, dir, objs[len(objs)-1].name)
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	within(t, "the chain", func() {
		_, err := r.Each(ctx, nil, func(v Version) error {
			_, _, err := v.Read(100, 10)
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%v", err)
		}
	})
}

// A large file kept as a change of another is known by its size alone.
func TestALargeFileInADelta(t *testing.T) {
	dir := made(t)
	size := maxObject + 100
	d := append(vint(1), vint(size)...)
	base := nameOf("blob", []byte("x"))
	writePack(t, dir, []packed{{name: base, kind: kindBlob, data: []byte("x")}, {name: hash{1}, kind: kindRefDelta, base: base, data: append(d, 1, 'x')}})
	fileIn(t, dir, hash{1})
	n := 0
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Each(context.Background(), nil, func(v Version) error {
		n++
		b, ok, err := v.Read(100, 10)
		if ok || len(b) != 0 {
			t.Errorf("%d bytes, whole %v", len(b), ok)
		}
		return err
	}); err != nil || n != 1 {
		t.Errorf("%d, %v", n, err)
	}
}

// The text of a delta itself can be a bomb.
func TestAHugeDeltaIsNotUnpacked(t *testing.T) {
	dir := made(t)
	base := nameOf("blob", []byte("x"))
	writePack(t, dir, []packed{{name: base, kind: kindBlob, data: []byte("x")}, {name: hash{1}, kind: kindRefDelta, base: base, data: make([]byte, maxObject+10)}})
	fileIn(t, dir, hash{1})
	n := 0
	if _, err := tryEach(dir, func(Version, []byte) { n++ }); err != nil || n != 0 {
		t.Errorf("%d read, %v", n, err)
	}
}

func TestApply(t *testing.T) {
	base := []byte("0123456789")
	for name, c := range map[string]struct {
		delta []byte
		want  string
		err   error
	}{
		"copy and insert":      {[]byte{10, 6, 0x91, 2, 3, 3, 'a', 'b', 'c'}, "234abc", nil},
		"copy from the start":  {[]byte{10, 2, 0x90, 2}, "01", nil},
		"nothing":              {[]byte{10, 0}, "", nil},
		"another base":         {[]byte{9, 2, 0x90, 2}, "", ErrDamaged},
		"past the base":        {[]byte{10, 5, 0x91, 6, 5}, "", ErrDamaged},
		"past the end":         {[]byte{10, 1, 0x90, 2}, "", ErrDamaged},
		"too little":           {[]byte{10, 3, 0x90, 2}, "", ErrDamaged},
		"the reserved command": {[]byte{10, 1, 0}, "", ErrDamaged},
		"a cut insert":         {[]byte{10, 3, 3, 'a'}, "", ErrDamaged},
		"a cut copy":           {[]byte{10, 3, 0x91, 1}, "", ErrDamaged},
		"no size":              {[]byte{10}, "", ErrDamaged},
		"too large":            {append([]byte{10}, vint(maxObject+1)...), "", ErrTooLarge},
	} {
		got, err := apply(base, c.delta)
		if !errors.Is(err, c.err) || string(got) != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// A copy without a size is of 64 KiB.
	big := bytes.Repeat([]byte("ab"), 1<<15)
	if got, err := apply(big, append(append(vint(1<<16), vint(1<<16)...), 0x80)); err != nil || !bytes.Equal(got, big) {
		t.Errorf("a copy without a size: %d, %v", len(got), err)
	}
}

// A byte changed anywhere in a pack or its index never gives a file that
// is not the one committed: it is an error, or it is counted as missing or
// not read, or it changed nothing.
func TestAChangedByteIsNeverBelieved(t *testing.T) {
	dir := newRepo(t)
	for _, s := range []string{"one", "two", "three"} {
		write(t, dir, "f", lines(20, s))
		save(t, dir, s)
	}
	git(t, dir, "repack", "-a", "-d", "-q", "-f")
	git(t, dir, "prune-packed")
	want, _ := each(t, dir)
	files, err := filepath.Glob(filepath.Join(dir, ".git", "objects", "pack", "*"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		if !strings.HasSuffix(f, ".pack") && !strings.HasSuffix(f, ".idx") {
			continue
		}
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
		good, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i := range good {
			bad := slices.Clone(good)
			bad[i] ^= 0x15
			if err := os.WriteFile(f, bad, 0o644); err != nil {
				t.Fatal(err)
			}
			got := 0
			r, err := Open(dir)
			if err != nil {
				continue
			}
			notRead := 0
			st, err := r.Each(context.Background(), nil, func(v Version) error {
				b, ok, err := v.Read(1<<20, 0)
				if err != nil {
					return err
				}
				if !ok {
					notRead++
					return nil
				}
				got++
				if v.Path != "f" || !slices.Contains(want["f"], string(b)) {
					t.Fatalf("%s, byte %d: a wrong file was believed", filepath.Ext(f), i)
				}
				return nil
			})
			r.Close()
			if err == nil && st.Missing == 0 && notRead == 0 && got != 3 {
				t.Errorf("%s, byte %d: %d files and no word of the rest", filepath.Ext(f), i, got)
			}
			n++
		}
		if err := os.WriteFile(f, good, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if n < 500 {
		t.Errorf("only %d changes tried", n)
	}
}

func FuzzPack(f *testing.F) {
	dir := newRepo(f)
	for _, s := range []string{"one", "two", "three"} {
		write(f, dir, "f", lines(10, s))
		save(f, dir, s)
	}
	git(f, dir, "repack", "-a", "-d", "-q", "-f")
	read := func(ext string) []byte {
		l, _ := filepath.Glob(filepath.Join(dir, ".git", "objects", "pack", "*"+ext))
		b, err := os.ReadFile(l[0])
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	head := git(f, dir, "rev-parse", "HEAD")
	f.Add(read(".pack"), read(".idx"))
	f.Fuzz(func(t *testing.T, p, x []byte) {
		dir := made(t)
		write(t, dir, ".git/refs/heads/main", head)
		write(t, dir, ".git/objects/pack/pack-x.pack", string(p))
		write(t, dir, ".git/objects/pack/pack-x.idx", string(x))
		_, _ = tryEach(dir, ignore)
	})
}

func FuzzApply(f *testing.F) {
	f.Add([]byte("0123456789"), []byte{10, 6, 0x91, 2, 3, 3, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, base, delta []byte) {
		if b, err := apply(base, delta); err == nil {
			_, d, _ := varint(delta)
			if n, _, _ := varint(d); n != int64(len(b)) {
				t.Errorf("%d bytes, the delta says %d", len(b), n)
			}
		}
	})
}

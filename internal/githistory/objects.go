package githistory

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"container/list"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The kinds of objects, by their numbers in a pack.
const (
	kindCommit   = 1
	kindTree     = 2
	kindBlob     = 3
	kindTag      = 4
	kindOfsDelta = 6
	kindRefDelta = 7
)

var kindNames = map[string]int{"commit": kindCommit, "tree": kindTree, "blob": kindBlob, "tag": kindTag}

const (
	maxIndex  = 1 << 30  // bytes of all pack indexes
	maxChain  = 4096     // deltas on deltas, one more than git makes
	cacheSize = 96 << 20 // bytes of objects kept to build others from
)

// object returns an object of at most maxObject bytes, checked against its
// name.
func (r *Repo) object(ctx context.Context, id hash) (int, []byte, error) {
	kind, size, data, err := r.read(ctx, id, maxObject, 0)
	if err != nil {
		return 0, nil, err
	}
	if size > maxObject {
		return 0, nil, ErrTooLarge
	}
	return kind, data, nil
}

// read returns an object of at most max bytes, checked against its name. Of
// a larger one it returns the kind, the size and what can be had of the
// first head bytes.
func (r *Repo) read(ctx context.Context, id hash, max int64, head int) (kind int, size int64, data []byte, err error) {
	if p, off := r.find(id); p != nil {
		kind, size, data, err = r.packed(ctx, p, off, max, head)
	} else {
		kind, size, data, err = r.loose(id, max, head)
	}
	if err != nil || size > max {
		return kind, size, data, err
	}
	h := sha1.New()
	for name, k := range kindNames {
		if k == kind {
			io.WriteString(h, name+" "+strconv.Itoa(len(data))+"\x00")
		}
	}
	h.Write(data)
	if !bytes.Equal(h.Sum(nil), id[:]) {
		return 0, 0, nil, ErrDamaged
	}
	return kind, size, data, nil
}

// inflate reads size bytes of zlib data from f, which must hold exactly
// that many, or the first n of them when n is smaller.
func inflate(f io.Reader, size, n int64) ([]byte, error) {
	z, err := zlib.NewReader(f)
	if err != nil {
		return nil, ErrDamaged
	}
	return readSized(z, size, n)
}

func readSized(z io.Reader, size, n int64) ([]byte, error) {
	// The buffer grows with what is there, not with what a header says.
	var b bytes.Buffer
	if _, err := io.Copy(&b, io.LimitReader(z, min(n, size+1))); err != nil {
		return nil, ErrDamaged
	}
	if int64(b.Len()) != min(n, size) {
		return nil, ErrDamaged
	}
	return b.Bytes(), nil
}

// whole asks inflate for all of it, and for a byte more that must not be.
func whole(size int64) int64 { return size + 1 }

// loose reads an object in a file of its own.
func (r *Repo) loose(id hash, max int64, head int) (int, int64, []byte, error) {
	s := hex.EncodeToString(id[:])
	name := filepath.Join("objects", s[:2], s[2:])
	info, err := r.common.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil, errMissing
	}
	if err != nil || !info.Mode().IsRegular() {
		return 0, 0, nil, ErrDamaged
	}
	f, err := r.common.Open(name)
	if err != nil {
		return 0, 0, nil, ErrDamaged
	}
	defer f.Close()
	z, err := zlib.NewReader(bufio.NewReader(f))
	if err != nil {
		return 0, 0, nil, ErrDamaged
	}
	b := bufio.NewReaderSize(z, 4096)
	line, err := b.ReadSlice(0)
	if err != nil || len(line) > 40 {
		return 0, 0, nil, ErrDamaged
	}
	word, num, _ := strings.Cut(string(line[:len(line)-1]), " ")
	kind := kindNames[word]
	size, err := strconv.ParseInt(num, 10, 64)
	if err != nil || size < 0 || kind == 0 {
		return 0, 0, nil, ErrDamaged
	}
	n := whole(size)
	if size > max {
		n = int64(head)
	}
	data, err := readSized(b, size, n)
	return kind, size, data, err
}

// pack is a pack file and its index.
type pack struct {
	f     *os.File
	size  int64
	index []byte
	count int
}

func (r *Repo) openPacks() error {
	dir := filepath.Join("objects", "pack")
	total := 0
	list, err := fs.ReadDir(r.common.FS(), filepath.ToSlash(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrDamaged
	}
	for _, d := range list {
		base, ok := strings.CutSuffix(d.Name(), ".idx")
		if !ok {
			continue
		}
		p, err := r.openPack(filepath.Join(dir, base))
		if err != nil {
			return err
		}
		if p != nil {
			r.packs = append(r.packs, p)
			if total += len(p.index); total > maxIndex {
				return ErrTooLarge
			}
		}
	}
	return nil
}

func (r *Repo) openRegular(name string) (*os.File, int64, error) {
	info, err := r.common.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, ErrDamaged
	}
	f, err := r.common.Open(name)
	if err != nil {
		return nil, 0, ErrDamaged
	}
	return f, info.Size(), nil
}

func (r *Repo) openPack(base string) (*pack, error) {
	idx, size, err := r.openRegular(base + ".idx")
	if idx == nil {
		return nil, err
	}
	defer idx.Close()
	if size > maxIndex {
		return nil, ErrTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(idx, maxIndex))
	if err != nil || len(b) < 8+256*4+40 {
		return nil, ErrDamaged
	}
	if !bytes.HasPrefix(b, []byte("\xfftOc\x00\x00\x00\x02")) {
		return nil, ErrFormat
	}
	p := &pack{index: b}
	last := uint32(0)
	for i := range 256 {
		n := p.fan(i)
		if n < last {
			return nil, ErrDamaged
		}
		last = n
	}
	p.count = int(last)
	if int64(len(b)) < 8+256*4+int64(p.count)*28+40 {
		return nil, ErrDamaged
	}
	if p.f, p.size, err = r.openRegular(base + ".pack"); p.f == nil {
		return nil, err // an index without its pack: git ignores it too
	}
	return p, nil
}

func (p *pack) fan(i int) uint32 { return binary.BigEndian.Uint32(p.index[8+4*i:]) }

// find looks an object up in the packs.
func (r *Repo) find(id hash) (*pack, int64) {
	for _, p := range r.packs {
		if off, ok := p.offset(id); ok {
			return p, off
		}
	}
	return nil, 0
}

const namesAt = 8 + 256*4

func (p *pack) offset(id hash) (int64, bool) {
	lo, hi := 0, int(p.fan(int(id[0])))
	if id[0] > 0 {
		lo = int(p.fan(int(id[0]) - 1))
	}
	for lo < hi {
		mid := (lo + hi) / 2
		at := namesAt + mid*20
		switch c := bytes.Compare(p.index[at:at+20], id[:]); {
		case c < 0:
			lo = mid + 1
		case c > 0:
			hi = mid
		default:
			n := binary.BigEndian.Uint32(p.index[namesAt+p.count*24+mid*4:])
			if n>>31 == 0 {
				return int64(n), true
			}
			big := namesAt + p.count*28 + int(n&0x7fffffff)*8
			if big+8 > len(p.index)-40 {
				return -1, true // reading there fails
			}
			return int64(binary.BigEndian.Uint64(p.index[big:]) & (1<<63 - 1)), true
		}
	}
	return 0, false
}

// head is the head of an object in a pack.
type head struct {
	kind int
	size int64 // of the data that follows: the object, or a delta
	data int64 // where the data begins
	base int64 // of a delta: where the object it changes begins
}

func (p *pack) head(off int64) (head, error) {
	var buf [48]byte
	if off < 12 || off >= p.size {
		return head{}, ErrDamaged
	}
	n, err := p.f.ReadAt(buf[:], off)
	if err != nil && !errors.Is(err, io.EOF) {
		return head{}, ErrDamaged
	}
	b := buf[:n]
	h := head{kind: int(b[0] >> 4 & 7), size: int64(b[0] & 15)}
	i, shift := 1, 4
	for c := b[0]; c&0x80 != 0; i++ {
		if i >= len(b) || shift > 53 {
			return head{}, ErrDamaged
		}
		c = b[i]
		h.size |= int64(c&0x7f) << shift
		shift += 7
	}
	switch h.kind {
	case kindCommit, kindTree, kindBlob, kindTag:
	case kindOfsDelta:
		if i >= len(b) {
			return head{}, ErrDamaged
		}
		c := b[i]
		i++
		back := int64(c & 0x7f)
		for c&0x80 != 0 {
			if i >= len(b) || back > 1<<54 {
				return head{}, ErrDamaged
			}
			c = b[i]
			i++
			back = (back+1)<<7 | int64(c&0x7f)
		}
		if h.base = off - back; back <= 0 || h.base < 12 {
			return head{}, ErrDamaged
		}
	case kindRefDelta:
		if i+20 > len(b) {
			return head{}, ErrDamaged
		}
		at, ok := p.offset(hash(b[i : i+20]))
		if !ok {
			return head{}, ErrDamaged
		}
		h.base = at
		i += 20
	default:
		return head{}, ErrDamaged
	}
	h.data = off + int64(i)
	return h, nil
}

func (p *pack) inflate(h head, n int64) ([]byte, error) {
	return inflate(bufio.NewReader(io.NewSectionReader(p.f, h.data, p.size-h.data)), h.size, n)
}

// packed reads an object in a pack, as read does, but does not check it.
func (r *Repo) packed(ctx context.Context, p *pack, off, max int64, first int) (int, int64, []byte, error) {
	// Down to an object that is whole, then up again.
	type step struct {
		off int64
		h   head
	}
	var deltas []step
	var kind int
	var data []byte
	tooLarge := int64(0)
	for at := off; ; {
		if err := ctx.Err(); err != nil {
			return 0, 0, nil, err
		}
		if o, ok := r.cache.get(cacheKey{p, at}); ok {
			kind, data = o.kind, o.data
			break
		}
		h, err := p.head(at)
		if err != nil {
			return 0, 0, nil, err
		}
		if h.kind < kindOfsDelta {
			kind = h.kind
			if len(deltas) == 0 && h.size > max {
				data, err = p.inflate(h, int64(first))
				return kind, h.size, data, err
			}
			if tooLarge > 0 {
				return kind, tooLarge, nil, nil
			}
			if h.size > maxObject {
				return 0, 0, nil, ErrTooLarge
			}
			if data, err = p.inflate(h, whole(h.size)); err != nil {
				return 0, 0, nil, err
			}
			r.cache.put(cacheKey{p, at}, cached{kind, data})
			break
		}
		if len(deltas) == 0 {
			// The size of the result is in the first bytes of the delta.
			b, err := p.inflate(h, min(20, h.size))
			if err != nil {
				return 0, 0, nil, err
			}
			_, b, _ = varint(b)
			size, _, ok := varint(b)
			if !ok {
				return 0, 0, nil, ErrDamaged
			}
			if size > maxObject {
				tooLarge = size // go on for the kind only
			}
		}
		if len(deltas) >= maxChain || tooLarge == 0 && h.size > maxObject {
			return 0, 0, nil, ErrTooLarge
		}
		deltas = append(deltas, step{at, h})
		at = h.base
	}
	if tooLarge > 0 {
		return kind, tooLarge, nil, nil
	}
	for i := len(deltas) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return 0, 0, nil, err
		}
		d, err := p.inflate(deltas[i].h, whole(deltas[i].h.size))
		if err != nil {
			return 0, 0, nil, err
		}
		if data, err = apply(data, d); err != nil {
			return 0, 0, nil, err
		}
		r.cache.put(cacheKey{p, deltas[i].off}, cached{kind, data})
	}
	size := int64(len(data))
	if size > max {
		data = data[:min(first, len(data))]
	}
	return kind, size, data, nil
}

// varint reads a size: seven bits a byte, the lowest first.
func varint(b []byte) (int64, []byte, bool) {
	var n int64
	for i, c := range b {
		if i > 8 {
			break
		}
		n |= int64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return n, b[i+1:], true
		}
	}
	return 0, nil, false
}

// apply makes the object a delta describes from its base.
func apply(base, delta []byte) ([]byte, error) {
	from, delta, ok1 := varint(delta)
	size, delta, ok2 := varint(delta)
	if !ok1 || !ok2 || from != int64(len(base)) {
		return nil, ErrDamaged
	}
	if size > maxObject {
		return nil, ErrTooLarge
	}
	var out []byte
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		var part []byte
		switch {
		case op == 0:
			return nil, ErrDamaged
		case op < 0x80:
			if len(delta) < int(op) {
				return nil, ErrDamaged
			}
			part, delta = delta[:op], delta[op:]
		default:
			var v [7]int64
			for i := range v {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, ErrDamaged
					}
					v[i], delta = int64(delta[0]), delta[1:]
				}
			}
			off := v[0] | v[1]<<8 | v[2]<<16 | v[3]<<24
			n := v[4] | v[5]<<8 | v[6]<<16
			if n == 0 {
				n = 0x10000
			}
			if off+n > int64(len(base)) {
				return nil, ErrDamaged
			}
			part = base[off : off+n]
		}
		if int64(len(out)+len(part)) > size {
			return nil, ErrDamaged
		}
		if out == nil {
			// A copy says little and gives much, so the size is believed
			// only as far as the base and the delta could fill it.
			out = make([]byte, 0, min(size, int64(len(base)+len(delta)+len(part))))
		}
		out = append(out, part...)
	}
	if int64(len(out)) != size {
		return nil, ErrDamaged
	}
	return out, nil
}

// cache keeps the objects used last, up to cacheSize bytes.
type cache struct {
	by    map[cacheKey]*list.Element
	order list.List
	bytes int
}

type cacheKey struct {
	p   *pack
	off int64
}

type cached struct {
	kind int
	data []byte
}

type cacheItem struct {
	key cacheKey
	cached
}

func (c *cache) get(k cacheKey) (cached, bool) {
	e, ok := c.by[k]
	if !ok {
		return cached{}, false
	}
	c.order.MoveToFront(e)
	return e.Value.(cacheItem).cached, true
}

func (c *cache) put(k cacheKey, v cached) {
	// What an entry costs beside its data counts too.
	if _, ok := c.by[k]; ok || len(v.data) > cacheSize/4 {
		return
	}
	if c.by == nil {
		c.by = map[cacheKey]*list.Element{}
	}
	c.by[k] = c.order.PushFront(cacheItem{k, v})
	c.bytes += len(v.data) + 200
	for c.bytes > cacheSize {
		e := c.order.Back()
		it := c.order.Remove(e).(cacheItem)
		delete(c.by, it.key)
		c.bytes -= len(it.data) + 200
	}
}

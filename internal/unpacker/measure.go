package unpacker

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Measuring an image before umoci unpacks it.
//
// umoci has no limits of its own, and the sizes a manifest declares are
// compressed ones, so a few honest kilobytes can still fill a disk. Each layer
// is therefore read through once and what it really expands to is counted.
// umoci then reads the same bytes from the same files, so this has to see in
// them what umoci sees: the same decompressor, the same trailing data, the same
// links. TestImageMeter_NeverCountsLessThanUmociMakes compares the two.
//
// The price is decompressing every layer twice.

// entryCost is what each file or directory is charged on top of its content: a
// file system block, so that millions of empty ones count for something too.
const entryCost = 4096

// attributeCost is the same for an extended attribute. Measured on APFS, where
// 480,000 of them with 110 character names took 113 MiB.
const attributeCost = 128

// What umoci may hold in zstd decoders. It never frees one until it exits, so
// all of an image's layers share this. Besides its window, each costs a little
// for buffers.
const (
	zstdMemory   = 2 << 30
	zstdOverhead = 4 << 20
)

// measureLayers holds an image to --max-image-bytes, and refuses what umoci
// cannot be trusted with. It returns the entries umoci will not reproduce.
// names is nil if the file system umoci will write to tells all names apart.
func measureLayers(ctx context.Context, tmpDir string, layers []layer, lim Limits, names *nameClashes) (skipped map[byte]int, err error) {
	m := newImageMeter(lim.MaxImageBytes)
	m.names, m.ignoresCase = names, names != nil
	zstdLayers := 0
	for _, l := range layers {
		if strings.HasSuffix(l.MediaType, "+zstd") {
			zstdLayers++
		}
	}
	if zstdLayers > 0 {
		m.zstdWindow = uint64(min(max(zstdMemory/zstdLayers-zstdOverhead, zstd.MinWindowSize), maxZstdWindow))
	}
	for _, l := range layers {
		if err := m.measureLayer(ctx, tmpDir, l); err != nil {
			return nil, fmt.Errorf("layer %s: %w", l.Digest, err)
		}
		if m.remaining < 0 {
			return nil, limitErrorf("image expands past the limit of %d bytes (--max-image-bytes)", lim.MaxImageBytes)
		}
	}
	return m.skipped, nil
}

// imageMeter follows an image's layers the way umoci applies them.
type imageMeter struct {
	remaining  int64
	zstdWindow uint64
	skipped    map[byte]int
	previous   []string // where the last entry went, for pathElements

	// links are the symlinks there have been, by resolved path. They matter
	// because umoci creates the directories a link points at, however many, when
	// an entry is written through it.
	//
	// Nothing is taken out again, since a layer can delete as often as it likes
	// and finding what is below a path takes long. Instead every link has a
	// number, counting up, and under has, for each path a link was ever at or
	// below, the number that a link there needs to still exist.
	links map[string]imageLink
	under map[string]int
	last  int // the number of the newest link
	lower int // the same, when this layer began
	paths int // roughly the bytes umoci takes to remember this layer's paths
	kept  int // roughly the bytes ever put in these maps, which do not shrink

	// Where case is ignored, "S" is the link "s" as well. spelled has how every
	// path in under was last written, with the number of the link that did.
	ignoresCase bool
	spelled     map[spelling]imageLink
	names       *nameClashes
}

type imageLink struct {
	target string
	number int
}

func newImageMeter(limit int64) *imageMeter {
	return &imageMeter{remaining: limit, zstdWindow: maxZstdWindow,
		skipped: map[byte]int{}, links: map[string]imageLink{},
		under: map[string]int{"": 0}, spelled: map[spelling]imageLink{}}
}

// measureLayer takes what l expands to off m.remaining, and stops reading once
// that is negative.
func (m *imageMeter) measureLayer(ctx context.Context, tmpDir string, l layer) error {
	src, err := blobPath(tmpDir, l)
	if err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()

	// Decoded by media type, which is how umoci chooses, and not by sniffing as
	// the tar path does: bytes that are a small gzip to one reader and a large
	// tar to the other would be measured as the first and unpacked as the second.
	var stream io.Reader
	drain := false
	switch {
	case strings.HasSuffix(l.MediaType, ".tar"):
		stream = f
	case strings.HasSuffix(l.MediaType, ".tar+gzip"):
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("open gzip: %w", err)
		}
		defer gz.Close()
		stream = gz
	case strings.HasSuffix(l.MediaType, ".tar+zstd"):
		zr, err := zstd.NewReader(f, zstd.WithDecoderMaxWindow(m.zstdWindow))
		if err != nil {
			return fmt.Errorf("open zstd: %w", err)
		}
		defer zr.Close()
		stream = zr
		// umoci reads on after the end of the tar, and a later frame can ask
		// for a window of its own.
		drain = true
	default:
		return fmt.Errorf("cannot unpack a layer of type %q", l.MediaType)
	}
	stream = ctxReader{ctx, stream}

	m.beginLayer()
	err = m.measureTar(ctx, tar.NewReader(stream))
	if err == nil && drain && m.remaining >= 0 {
		_, err = io.Copy(io.Discard, stream)
	}
	if errors.Is(err, zstd.ErrWindowSizeExceeded) {
		return limitErrorf("its zstd window is over the %d bytes this image may use per layer", m.zstdWindow)
	}
	return err
}

func (m *imageMeter) beginLayer() {
	m.lower, m.previous, m.paths = m.last, nil, 0
}

func (m *imageMeter) measureTar(ctx context.Context, tr *tar.Reader) error {
	for m.remaining >= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if err := m.entry(hdr); err != nil {
			return fmt.Errorf("entry %q: %w", hdr.Name, err)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(tr, max(m.remaining, 0)+1))
		if err != nil {
			return fmt.Errorf("read %q: %w", hdr.Name, err)
		}
		m.remaining -= n
	}
	return nil
}

// maxKept is how much an imageMeter may remember. Ordinary images need a few
// MiB. --max-image-bytes does not do for this: it is meant for a disk. mapEntry
// is about what an entry in links, or in under and spelled, takes.
const maxKept, mapEntry = 256 << 20, 200

// maxPaths is how much umoci may remember of a layer. A million files with paths
// of 200 characters fit.
const maxPaths = 1 << 30

// entry charges one tar entry, content aside, and keeps track of what it does
// to the links. The steps are those of UnpackEntry in umoci's oci/layer.
func (m *imageMeter) entry(hdr *tar.Header) error {
	if m.kept > maxKept {
		return limitErrorf("the image's paths take more than %d bytes to keep track of", maxKept)
	}
	m.remaining -= int64(len(hdr.Name) + len(hdr.Linkname))
	for k, v := range hdr.PAXRecords { // extended attributes, mostly
		m.remaining -= int64(len(k) + len(v) + attributeCost)
	}
	// Before anything takes them apart. Nothing this long can be created.
	if len(hdr.Name) > maxPath || len(hdr.Linkname) > maxPath {
		return errors.New("its path or link target is longer than any path can be")
	}
	name := path.Clean("/" + hdr.Name)
	if name == "/" {
		m.remaining -= entryCost
		return nil
	}
	dir, base := path.Split(name)
	dir, err := m.resolve(dir)
	if err != nil {
		return err
	}
	name = dir + "/" + base
	if err := m.checkPath(name); err != nil {
		return err
	}

	var added int
	m.previous, added = pathElements(m.previous, name)
	m.remaining -= int64(added) * entryCost
	// Measured with umoci 0.6.0: 2.1 KB for a path of 800 characters.
	m.paths += 3*len(name) + added*mapEntry
	if m.paths > maxPaths {
		return limitErrorf("the paths in this layer take umoci more than %d bytes to keep track of", maxPaths)
	}

	if removed, ok := strings.CutPrefix(base, ".wh."); ok {
		switch removed {
		case ".", "..":
			// umoci joins this to the directory and deletes the result, which
			// for ".." at the top is the directory *around* the image.
			return errors.New("it is a whiteout that names a directory above itself")
		case "", ".wh..opq":
			name = dir
		default:
			name = dir + "/" + removed
			if err := m.checkPath(name); err != nil {
				return err
			}
		}
		m.kept += m.names.add(name, false) // it deletes the other one
		m.forget(name, m.lower+1)          // what this layer has put there stays
		return nil
	}

	m.kept += m.names.add(name, hdr.Typeflag == tar.TypeDir)
	if hdr.Typeflag == tar.TypeDir {
		if _, ok := m.linkAt(name); ok {
			m.forget(name, m.last+1)
		}
		return nil
	}
	m.forget(name, m.last+1)
	switch hdr.Typeflag {
	case tar.TypeSymlink:
		// Cloned because it is a piece of the whole extended header, which can
		// be 1 MiB and would be kept with it.
		m.link(name, strings.Clone(hdr.Linkname))
	case tar.TypeLink:
		// A hard link to a symlink is that symlink again, in another place.
		dir, base := path.Split(path.Clean("/" + hdr.Linkname))
		if dir, err = m.resolve(dir); err != nil {
			return err
		}
		if err := m.checkPath(dir + "/" + base); err != nil {
			return err
		}
		if l, ok := m.linkAt(dir + "/" + base); ok {
			m.link(name, l.target)
		}
	case tar.TypeChar, tar.TypeBlock:
		m.skipped[hdr.Typeflag]++ // rootless umoci leaves an empty file
	}
	return nil
}

func (m *imageMeter) link(name, target string) {
	m.last++
	m.links[name] = imageLink{target, m.last}
	m.kept += len(name) + len(target) + mapEntry
	eachPrefix(name, m.ignoresCase, func(p string, key spelling) {
		if _, ok := m.under[p]; !ok {
			m.under[p] = 0
			m.kept += mapEntry
		}
		if m.ignoresCase {
			m.spelled[key] = imageLink{p, m.last}
		}
	})
}

// forget drops the links at or below name with a number under before.
func (m *imageMeter) forget(name string, before int) {
	if _, ok := m.under[name]; ok {
		m.under[name] = max(m.under[name], before)
	}
}

// needed is the number a link at name needs to exist.
func (m *imageMeter) needed(name string) int {
	n := m.under[""]
	eachPrefix(name, false, func(p string, _ spelling) { n = max(n, m.under[p]) })
	return n
}

func (m *imageMeter) linkAt(name string) (imageLink, bool) {
	l, ok := m.links[name]
	return l, ok && l.number >= m.needed(name)
}

// eachPrefix calls f for /a, /a/b and /a/b/c, given the last. key is only
// worked out if withKey is set.
func eachPrefix(name string, withKey bool, f func(p string, key spelling)) {
	var key spelling
	for start := 1; start <= len(name); {
		end := len(name)
		if i := strings.IndexByte(name[start:], '/'); i >= 0 {
			end = start + i
		}
		if withKey {
			key = key.child(name[start:end])
		}
		f(name[:end], key)
		start = end + 1
	}
}

// checkSpelling refuses a path that differs from that of a link, or of a
// directory with links in it, only in ways the file system ignores. umoci would
// go through the link where the meter sees another name. Files overwrite each
// other in such an image, so it could not be unpacked faithfully here anyway.
func (m *imageMeter) checkSpelling(p string, key spelling) error {
	if other, ok := m.spelled[key]; ok && other.target != p && other.number >= m.needed(other.target) {
		return fmt.Errorf("%q and %q are the same path on this file system, which ignores the difference", p, other.target)
	}
	return nil
}

// checkPath is checkSpelling for a path that has not been taken apart.
func (m *imageMeter) checkPath(p string) error {
	if !m.ignoresCase {
		return nil
	}
	return m.checkSpelling(p, spellingOf(p))
}

// spelling stands for all the ways to write a path that a file system such as
// APFS or HFS+ treats as one. It is a hash, built up one name at a time, so that
// it stays small and cheap however long the path is.
type spelling [sha256.Size]byte

func (s spelling) child(name string) spelling {
	name = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return -1 // HFS+ skips some of these; skipping more only refuses more
		}
		return r
	}, name)
	// Fold leaves Cherokee as it is, in which a file system does ignore case.
	// So does SimpleFold with the letters that fold to two, hence both.
	name = strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, norm.NFD.String(cases.Fold().String(norm.NFD.String(name))))
	return sha256.Sum256(append(s[:], name...))
}

func spellingOf(p string) (s spelling) {
	for _, name := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		s = s.child(name)
	}
	return s
}

// nameClashes finds the files that replace each other only because the file
// system ignores case. That is no reason to refuse: images with Linux's headers
// have xt_MARK.h and xt_mark.h. But image/ then lacks one of them, so it is said.
//
// Both sides are hashes, seeded so that collisions cannot be prepared, because
// an image can have millions of paths.
type nameClashes struct {
	seed    maphash.Seed
	written map[uint64]writtenAs // how a path was first written, by its spelling
	count   int
	example string
}

type writtenAs struct {
	path   uint64
	isDir  bool
	joined bool // it is a directory, and another spelling of it is in there too
}

// newNameClashes returns nil, on which every method does nothing, if the file
// system of dir tells all names apart.
func newNameClashes(dir string) (*nameClashes, error) {
	ignoresCase, err := dirIgnoresCase(dir)
	if err != nil || !ignoresCase {
		return nil, err
	}
	return &nameClashes{seed: maphash.MakeSeed(), written: map[uint64]writtenAs{}}, nil
}

// add records an absolute path, and returns about how much memory that took.
// Two directories do not clash, they join. After a directory is deleted by a later
// layer its files still count, so for an image this can say too much.
func (c *nameClashes) add(name string, isDir bool) (kept int) {
	if c == nil {
		return 0
	}
	eachPrefix(name, true, func(p string, key spelling) {
		k, path := maphash.Bytes(c.seed, key[:]), maphash.String(c.seed, p)
		isDir := isDir || p != name
		first, ok := c.written[k]
		clash := false
		switch {
		case !ok:
			first = writtenAs{path: path, isDir: isDir}
			kept += 60
		case first.path == path:
			clash = first.joined && !isDir
			first.isDir = isDir
		case isDir && first.isDir:
			first.joined = true
		default:
			clash = true
		}
		c.written[k] = first
		if clash {
			if c.count++; c.count == 1 {
				c.example = strings.Clone(name)
			}
		}
	})
	return kept
}

// omitted is what to put in result.json.
func (c *nameClashes) omitted() []string {
	if c == nil || c.count == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d files replaced another whose name this file system takes for the same, usually because it ignores case (first: %q)", c.count, c.example)}
}

// dirIgnoresCase reports whether two spellings can be one file in dir: in
// another case, or with an accent composed differently, which even a Mac's
// case-sensitive file system ignores. It tries that out, since neither the
// operating system nor the path tells: a Linux container can be writing to a
// folder on a Mac.
func dirIgnoresCase(dir string) (bool, error) {
	probe := filepath.Join(dir, "probe-\u00e9")
	if err := os.WriteFile(probe, nil, 0600); err != nil {
		return false, fmt.Errorf("probe the output file system: %w", err)
	}
	defer os.Remove(probe) //nolint:errcheck // the directory is scratch space
	for _, other := range []string{"PROBE-\u00e9", "probe-e\u0301"} {
		if _, err := os.Lstat(filepath.Join(dir, other)); err == nil {
			return true, nil
		}
	}
	return false, nil
}

// maxLinks is where umoci gives up too. maxPath is Linux's limit on a path, and
// maxSteps is for a path that keeps going down and up again.
const maxPath, maxLinks, maxSteps = 4096, 255, 2 * 4096

// resolve follows the image's own links in dir, inside the image, and returns
// a path with no trailing slash: "" is the root. Paths longer than any system
// accepts, and link chains that go nowhere, are refused; umoci fails on them.
func (m *imageMeter) resolve(dir string) (string, error) {
	if len(m.links) == 0 {
		return strings.TrimSuffix(path.Clean("/"+dir), "/"), nil
	}
	todo := strings.Split(dir, "/")
	resolved := ""
	// Of resolved and of each directory above it: its spelling, and the number
	// a link in it needs. Kept because asking needed at every step is quadratic.
	type directory struct {
		key    spelling
		needed int
	}
	dirs := []directory{{needed: m.under[""]}}
	followed := 0
	for steps := 0; len(todo) > 0; steps++ {
		if steps > maxSteps || followed > maxLinks || len(todo) > maxPath || len(resolved) > maxPath {
			return "", errors.New("its path is too long or loops")
		}
		next := todo[0]
		todo = todo[1:]
		switch next {
		case "", ".":
			continue
		case "..":
			resolved = resolved[:max(strings.LastIndexByte(resolved, '/'), 0)]
			dirs = dirs[:max(len(dirs)-1, 1)]
			continue
		}
		candidate := resolved + "/" + next
		d := dirs[len(dirs)-1]
		d.needed = max(d.needed, m.under[candidate])
		if m.ignoresCase {
			d.key = d.key.child(next)
			if err := m.checkSpelling(candidate, d.key); err != nil {
				return "", err
			}
		}
		l, ok := m.links[candidate]
		if !ok || l.number < d.needed {
			resolved = candidate
			dirs = append(dirs, d)
			continue
		}
		if path.IsAbs(l.target) {
			resolved = ""
			dirs = dirs[:1]
		}
		followed++
		todo = append(strings.Split(l.target, "/"), todo...)
	}
	return resolved, nil
}

// pathElements splits an entry's name, and counts what the entry adds: itself,
// and the parent directories it does not share with the previous entry, since
// extracting it creates those too. Archives list siblings together, so this is
// close to the real count without remembering every path. It can count a
// directory twice in an archive that jumps around, never too few, provided the
// name has no links left to follow.
func pathElements(previous []string, name string) (elements []string, added int) {
	elements = strings.Split(filepath.Clean("/" + name)[1:], "/")
	shared := 0
	for shared < len(elements)-1 && shared < len(previous) && elements[shared] == previous[shared] {
		shared++
	}
	return elements, len(elements) - shared
}

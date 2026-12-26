package unpacker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Config holds all runtime configuration passed from the CLI.
type Config struct {
	Image        string
	OutputDir    string
	AllowedTypes []string
	Insecure     bool
	// AllowInsecureCredentials permits basic auth over plain HTTP, which is
	// otherwise refused because the password would travel in the clear.
	AllowInsecureCredentials bool
	WithReferrers            bool
	MaxReferrers             int
	// Platform selects one entry from an image index, e.g. "linux/arm64".
	// Empty means crane's default. It has no meaning for a bare OCI artifact,
	// which has no platform, so Pull warns rather than failing there.
	Platform string
	Creds    *Credentials
	Verify   VerifyConfig
	Limits
}

// maxReferrers resolves the configured cap, treating unset as the default for
// the same reason Limits.withDefaults does: this is a safety control, so zero
// must never mean unlimited.
func (c *Config) maxReferrers() int {
	if c.MaxReferrers <= 0 {
		return DefaultMaxReferrers
	}
	return c.MaxReferrers
}

// Default extraction limits. A tar.gz says nothing trustworthy about how much
// it expands to, so extraction is bounded by what is actually written rather
// than by any header the archive declares.
const (
	DefaultMaxTotalBytes int64 = 1 << 30   // 1 GiB
	DefaultMaxFileBytes  int64 = 512 << 20 // 512 MiB
	DefaultMaxEntries    int   = 100_000
	// Manifests and image configs are read into memory whole and are
	// kilobytes in practice. 4 MiB is what the OCI distribution spec asks
	// registries to accept and what oras-go allows itself.
	DefaultMaxManifestBytes int64 = 4 << 20
	// Container images are far larger than charts: python:3.13 alone passes
	// 1 GiB. This is a backstop against a bomb, not an estimate of a good size.
	DefaultMaxImageBytes int64 = 10 << 30
	// A referrers listing is registry-controlled and each entry is a separate
	// download; 100 is far past any real image's attachments.
	DefaultMaxReferrers int = 100
)

// Limits bounds what one archive may expand to on disk.
type Limits struct {
	MaxTotalBytes int64
	MaxFileBytes  int64
	MaxEntries    int
	// MaxManifestBytes bounds one manifest or image config.
	MaxManifestBytes int64
	// MaxImageBytes bounds what a container image's layers expand to together.
	// It stands in for the first three on the umoci path.
	MaxImageBytes int64
}

// withDefaults fills in any unset field. Zero and negative both mean "not
// configured" and resolve to the default — these are a safety control, so an
// unset value must never mean unlimited.
func (l Limits) withDefaults() Limits {
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultMaxFileBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = DefaultMaxEntries
	}
	if l.MaxManifestBytes <= 0 {
		l.MaxManifestBytes = DefaultMaxManifestBytes
	}
	if l.MaxImageBytes <= 0 {
		l.MaxImageBytes = DefaultMaxImageBytes
	}
	return l
}

// maxLayers bounds a manifest's layers by count. Their declared sizes do not:
// an empty layer is free by that measure, and still costs requests, files and,
// in go-containerregistry, a goroutine that parses the whole manifest again.
// Container runtimes stop well below this.
const maxLayers = 1000

func tooManyLayers(n int) error {
	return limitErrorf("manifest lists %d layers, over the fixed limit of %d", n, maxLayers)
}

type layer struct {
	ocispec.Descriptor
	file string // name under tmp/ on the oras path, one path element
}

// parseLayers reads a manifest's layers and decides what each is called on
// disk. Pull and Unpack both go through here, so the name a blob is written
// under and the name it is looked up by cannot disagree.
//
// Titles and digests both come from the registry. A title is reduced to a bare
// file name, and a digest is validated before anything calls Encoded() on it:
// go-digest checks nothing there, so "sha256:../x" yields "../x" and a digest
// with no colon panics. reserved names, in lower case, are never handed out.
func parseLayers(manifestBytes []byte, reserved ...string) ([]layer, error) {
	var m struct {
		Layers []ocispec.Descriptor `json:"layers"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	if len(m.Layers) > maxLayers {
		return nil, tooManyLayers(len(m.Layers))
	}

	// Every hash is reserved up front, so a title that spells out another
	// layer's hash cannot take the name that layer falls back to. Names are
	// compared case-folded because macOS file systems usually are.
	taken := map[string]bool{}
	for _, name := range reserved {
		taken[name] = true
	}
	for _, d := range m.Layers {
		if err := d.Digest.Validate(); err != nil {
			return nil, fmt.Errorf("layer has an invalid digest %q: %w", d.Digest, err)
		}
		taken[strings.ToLower(d.Digest.Encoded())] = true
	}

	layers := make([]layer, 0, len(m.Layers))
	for _, d := range m.Layers {
		hex := d.Digest.Encoded()
		name := safeFileName(d.Annotations[ocispec.AnnotationTitle], hex)
		if taken[strings.ToLower(name)] {
			name = hex
		}
		if name != filepath.Base(name) || !filepath.IsLocal(name) {
			return nil, fmt.Errorf("layer %s resolves outside tmp dir", d.Digest)
		}
		taken[strings.ToLower(name)] = true
		layers = append(layers, layer{Descriptor: d, file: name})
	}
	return layers, nil
}

// Unpack reads manifest.json from outputDir and extracts the artifact to outputDir/image/.
// It selects one of three paths:
//   - Path 1: tar extract (ORAS artifact, mediaType matches allowed list)
//   - Path 2: umoci exec (OCI image)
//   - Path 3: file copy (plain files, no tarball or blobs dir found)
//
// The output directory appears only once the unpack has fully succeeded: a
// half-extracted image/ left behind by a failed run reads as a complete
// artifact to anything that looks at the directory rather than the exit code.
//
// omitted describes what the artifact held that is not in image/.
func Unpack(ctx context.Context, cfg *Config) (omitted []string, err error) {
	imageDir := filepath.Join(cfg.OutputDir, "image")
	stagingDir := filepath.Join(cfg.OutputDir, ".image.staging")
	previousDir := filepath.Join(cfg.OutputDir, ".image.previous")

	// A previous crash could have left either behind; umoci also refuses to
	// unpack into a directory that already exists.
	for _, dir := range []string{stagingDir, previousDir} {
		if err := RemoveTree(dir); err != nil {
			return nil, fmt.Errorf("clear %s: %w", filepath.Base(dir), err)
		}
	}

	if omitted, err = unpackInto(ctx, cfg, stagingDir); err != nil {
		RemoveTree(stagingDir) //nolint:errcheck // already returning an error
		return nil, err
	}

	// The old tree is moved aside rather than deleted in place, so something
	// polling image/ sees all of one tree or all of the other, never a tree
	// being deleted. Between the two renames it sees none, for an instant.
	// tmp/ is deliberately left in place either way, for debugging.
	if err := os.Rename(imageDir, previousDir); err != nil && !os.IsNotExist(err) {
		RemoveTree(stagingDir) //nolint:errcheck // already returning an error
		return nil, fmt.Errorf("move previous image dir aside: %w", err)
	}
	if err := os.Rename(stagingDir, imageDir); err != nil {
		os.Rename(previousDir, imageDir) //nolint:errcheck // best effort, already returning an error
		RemoveTree(stagingDir)           //nolint:errcheck // same
		return nil, fmt.Errorf("publish image dir: %w", err)
	}
	if err := RemoveTree(previousDir); err != nil {
		log.Printf("warning: could not remove the previous image, left in %s: %v", previousDir, err)
	}
	return omitted, nil
}

// RemoveTree is os.RemoveAll for a tree umoci may have written. Images contain
// read-only directories, which cannot be emptied until they are made writable.
func RemoveTree(dir string) error {
	if err := os.RemoveAll(dir); err == nil {
		return nil
	}
	// WalkDir does not follow links, so this stays inside dir.
	filepath.WalkDir(dir, func(path string, d os.DirEntry, _ error) error { //nolint:errcheck // RemoveAll reports what is left
		if d != nil && d.IsDir() {
			os.Chmod(path, 0700) //nolint:errcheck // same
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func unpackInto(ctx context.Context, cfg *Config, imageDir string) (omitted []string, err error) {
	tmpDir := filepath.Join(cfg.OutputDir, "tmp")
	// Resolved once here; everything below takes limits that are already
	// defaulted, so no inner step can re-apply them to a running budget.
	lim := cfg.Limits.withDefaults()

	var layers, allowed []layer
	allowedArchive := false

	manifestPath := filepath.Join(cfg.OutputDir, "manifest.json")
	if data, err := os.ReadFile(manifestPath); err == nil {
		if layers, err = parseLayers(data); err != nil {
			return nil, err
		}
		// Every matching layer is extracted, not just the first. An artifact
		// can carry several blobs, and dropping the rest loses content with no
		// error — the worst failure mode for something feeding an audit.
		for _, l := range layers {
			if allowedMediaType(l.MediaType, cfg.AllowedTypes) {
				allowed = append(allowed, l)
				if path, err := blobPath(tmpDir, l); err == nil && isArchive(path) {
					allowedArchive = true
				}
			}
		}
	} else {
		log.Printf("manifest.json not found, proceeding without mediatype information: %v", err)
	}

	blobsDir := filepath.Join(tmpDir, "blobs", "sha256")
	hasTar := firstFileIsArchive(tmpDir)
	hasBlobs := dirExists(blobsDir)

	// hasTar: oras file store saved blob by annotated filename (e.g. chart-1.0.0.tgz)
	// hasBlobs: OCI layout with blobs/sha256/ structure (crane output or oras with digest naming)
	// allowedArchive: hasTar looks at one file, whichever sorts first, and the
	// registry picks the names. It must not be able to turn extraction off.
	if hasTar || hasBlobs || allowedArchive {
		if len(allowed) > 0 {
			for _, l := range layers {
				if !allowedMediaType(l.MediaType, cfg.AllowedTypes) {
					omitted = append(omitted, fmt.Sprintf("layer %s: type %q does not match --mediatype", l.Digest, l.MediaType))
				}
			}
			skipped, err := extractLayers(ctx, tmpDir, imageDir, allowed, lim)
			if len(skipped) > 0 {
				omitted = append(omitted, fmt.Sprintf("%d tar entries that are not files or directories: %s",
					totalSkipped(skipped), describeSkipped(skipped)))
			}
			for _, o := range omitted {
				log.Printf("warning: not in image/: %s", o)
			}
			return omitted, err
		}
		if err := measureLayers(ctx, tmpDir, layers, lim); err != nil {
			return nil, err
		}
		return nil, runUmoci(ctx, tmpDir, imageDir)
	}

	if n := len(layers) - len(allowed); n > 0 {
		log.Printf("warning: %d of %d layers do not match --mediatype; none is an archive, so all are copied as they are", n, len(layers))
	}
	return nil, CopyFiles(ctx, tmpDir, imageDir, lim)
}

// allowedMediaType reports whether mediaType is covered by --mediatype.
//
// A value containing "/" is matched in full, so --mediatype
// application/vnd.cncf.helm.chart.content.v1.tar+gzip means exactly that.
// A bare word like "helm" matches a whole component of the media type —
// "helm" covers application/vnd.cncf.helm.chart.content.v1.tar+gzip but not
// application/vnd.example.nothelm.v1+json, which a plain substring test let
// through.
func allowedMediaType(mediaType string, allowedTypes []string) bool {
	for _, allowed := range allowedTypes {
		if allowed == "" {
			continue
		}
		if strings.Contains(allowed, "/") {
			if strings.EqualFold(mediaType, allowed) {
				return true
			}
			continue
		}
		for _, part := range mediaTypeComponents(mediaType) {
			if strings.EqualFold(part, allowed) {
				return true
			}
		}
	}
	return false
}

// mediaTypeComponents splits a media type into the words that make it up:
// application/vnd.cncf.flux.content.v1.tar+gzip becomes application, vnd,
// cncf, flux, content, v1, tar, gzip.
func mediaTypeComponents(mediaType string) []string {
	return strings.FieldsFunc(mediaType, func(r rune) bool {
		switch r {
		case '/', '.', '+', '-', ';', ' ', ',', '_':
			return true
		}
		return false
	})
}

// extractLayers extracts every allowed layer into imageDir in manifest order,
// so a later layer overwrites an earlier one exactly as an image would.
// lim must already be resolved by withDefaults.
func extractLayers(ctx context.Context, tmpDir, imageDir string, layers []layer, lim Limits) (skipped map[byte]int, err error) {
	skipped = map[byte]int{}
	if err := os.MkdirAll(imageDir, 0755); err != nil {
		return nil, fmt.Errorf("create image dir: %w", err)
	}
	// The budget is shared across layers: --max-total-bytes and --max-entries
	// bound what the artifact expands to, not what each of its layers does.
	budget := lim
	for _, l := range layers {
		src, err := blobPath(tmpDir, l)
		if err != nil {
			return nil, err
		}
		written, entries, err := extractTar(ctx, src, imageDir, budget, skipped)
		if err != nil {
			return nil, fmt.Errorf("extract layer %s: %w", l.Digest, err)
		}
		budget.MaxTotalBytes -= written
		budget.MaxEntries -= entries
	}
	if len(layers) > 1 {
		log.Printf("extracted %d layers", len(layers))
	}
	return skipped, nil
}

// blobPath finds where Pull put a layer's blob: in an OCI layout on the crane
// path, or under the name parseLayers chose on the oras path. The layout is
// tried first because it is addressed by digest alone, so a title such as
// "index.json" cannot point at one of the layout's own files.
func blobPath(tmpDir string, l layer) (string, error) {
	for _, c := range []string{
		filepath.Join(tmpDir, "blobs", l.Digest.Algorithm().String(), l.Digest.Encoded()),
		filepath.Join(tmpDir, l.file),
	} {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("no blob on disk for layer %s", l.Digest)
}

// firstFileIsArchive reports whether the first regular file in dir looks like
// an archive this package can extract. It is a routing hint only — what gets
// extracted comes from the manifest.
func firstFileIsArchive(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		return isArchive(filepath.Join(dir, e.Name()))
	}
	return false
}

func isArchive(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	_, kind := sniffCompression(bufio.NewReader(f))
	return kind != compressionUnknown
}

func dirExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ExtractTar extracts a .tar.gz file to destDir, bounded by lim. A zero-value
// lim resolves to the defaults. Exported for testing.
func ExtractTar(ctx context.Context, tarPath, destDir string, lim Limits) error {
	_, _, err := extractTar(ctx, tarPath, destDir, lim.withDefaults(), map[byte]int{})
	return err
}

// extractTar is ExtractTar plus the bytes and entries used, so a caller
// extracting several layers can share one budget between them. lim must
// already be resolved by withDefaults. Entries of a kind that is never
// extracted are counted in skipped.
func extractTar(ctx context.Context, tarPath, destDir string, lim Limits, skipped map[byte]int) (total int64, entries int, err error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open tar: %w", err)
	}
	defer f.Close()

	stream, closeStream, err := tarStream(f)
	if err != nil {
		return 0, 0, err
	}
	defer closeStream()

	// Wrapped here so that every read is covered, including the ones tar makes
	// itself to skip the body of an entry nothing below extracts.
	tr := tar.NewReader(ctxReader{ctx, stream})
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)

	var previous []string

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return total, entries, fmt.Errorf("read tar entry: %w", err)
		}

		var added int
		previous, added = pathElements(previous, hdr.Name)
		entries += added
		if entries > lim.MaxEntries {
			return total, entries, limitErrorf("archive has more than %d entries (--max-entries)", lim.MaxEntries)
		}

		target := filepath.Join(destDir, filepath.Clean(hdr.Name))
		// skip the root directory entry (e.g. "./") — it resolves to destDir itself
		if target == filepath.Clean(destDir) {
			continue
		}
		if !strings.HasPrefix(target, cleanDest) {
			return total, entries, fmt.Errorf("illegal path in tar: %s", hdr.Name)
		}

		// Perm() keeps only the 0777 bits, dropping setuid/setgid/sticky:
		// an archive must not be able to plant a privileged binary. clampMode
		// then handles the merely awkward cases Perm() has no opinion about.
		mode := clampMode(hdr.FileInfo().Mode().Perm(), hdr.Typeflag == tar.TypeDir)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, mode); err != nil {
				return total, entries, err
			}
		// The last two are regular files with content, by older names. Every
		// other tool extracts them, so skipping them would lose data.
		case tar.TypeReg, tar.TypeCont, tar.TypeGNUSparse:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return total, entries, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return total, entries, err
			}
			// Read one byte past whichever limit binds first, so an
			// over-large entry is detected without writing it out in full.
			// hdr.Size is not consulted: it is attacker-controlled, and only
			// the bytes actually written bound what lands on disk.
			allowed := lim.MaxFileBytes
			if remaining := lim.MaxTotalBytes - total; remaining < allowed {
				allowed = remaining
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, allowed+1))
			// Errors can surface at flush time (ENOSPC, quota, a network
			// filesystem) long after every in-flight byte check passed.
			// Unpack publishes image/ atomically on success, so an
			// unchecked Close here publishes a truncated file as complete.
			// Same shape as CopyFiles below.
			if copyErr == nil {
				copyErr = out.Sync()
			}
			if closeErr := out.Close(); copyErr == nil {
				copyErr = closeErr
			}
			if copyErr != nil {
				return total, entries, copyErr
			}
			switch {
			case n > lim.MaxFileBytes:
				return total, entries, limitErrorf("file %s exceeds the %d byte limit for a single file (--max-file-bytes)",
					hdr.Name, lim.MaxFileBytes)
			case total+n > lim.MaxTotalBytes:
				return total, entries, limitErrorf("archive expands past the %d byte total limit (--max-total-bytes)",
					lim.MaxTotalBytes)
			}
			total += n

		case tar.TypeXGlobalHeader:
			// Archive metadata, not an entry that was dropped: counting it
			// would put a warning on every git-archive tarball.

		default:
			// Only directories and regular files are ever created. Symlinks,
			// hardlinks, devices and FIFOs are dropped on purpose: link
			// entries are where the 2026 extraction CVEs live — oras-go's
			// hardlink escape (CVE-2026-50163), moby/go-archive's symlink
			// TOCTOU (CVE-2026-17106), Helm's dot-segment collapse
			// (CVE-2026-35206) — because validating a link target and then
			// acting on it are two different moments. Not creating them at
			// all has no such gap. Do not "fix" this by adding link support.
			//
			// The cost is that an artifact containing links extracts
			// incomplete, so say so rather than dropping them silently.
			skipped[hdr.Typeflag]++
		}
	}
	return total, entries, nil
}

// Modes an extracted entry may take. The archive chooses within these, so a
// hostile or merely careless one cannot produce a world-writable directory or
// a file its owner cannot read. This is about the awkward cases; the dangerous
// ones (setuid, setgid, sticky) are already gone by the time this is called.
const (
	// Nothing extracted is group- or world-writable. 0022 is the conventional
	// umask and the reason 0777 directories are a surprise when they appear.
	extractUmask = 0o022
	// Owner can always read a file and traverse a directory it owns, so a
	// 0000 entry does not produce a tree that cannot be read back.
	minFileMode = 0o400
	minDirMode  = 0o700
)

func clampMode(mode os.FileMode, isDir bool) os.FileMode {
	mode &^= extractUmask
	if isDir {
		return mode | minDirMode
	}
	return mode | minFileMode
}

// tar type flags carry no names in archive/tar, and a bare byte in a log line
// tells nobody anything.
var tarTypeNames = map[byte]string{
	tar.TypeSymlink: "symlink", tar.TypeLink: "hardlink", tar.TypeChar: "char device",
	tar.TypeBlock: "block device", tar.TypeFifo: "fifo", tar.TypeXGlobalHeader: "global header",
}

func totalSkipped(skipped map[byte]int) int {
	n := 0
	for _, c := range skipped {
		n += c
	}
	return n
}

func describeSkipped(skipped map[byte]int) string {
	parts := make([]string, 0, len(skipped))
	for flag, count := range skipped {
		name, ok := tarTypeNames[flag]
		if !ok {
			name = fmt.Sprintf("type %q", flag)
		}
		parts = append(parts, fmt.Sprintf("%s x%d", name, count))
	}
	sort.Strings(parts) // map order is random; a log line that reorders run to run is noise
	return strings.Join(parts, ", ")
}

// measureLayers holds an image to --max-image-bytes before umoci unpacks it.
// umoci has no limits of its own, and the sizes a manifest declares are
// compressed ones, so a few honest kilobytes can still fill a disk. Each layer
// is therefore read through once and what it really expands to is counted.
// umoci then reads the same bytes from the same files.
//
// The price is decompressing every layer twice.
func measureLayers(ctx context.Context, tmpDir string, layers []layer, lim Limits) error {
	remaining := lim.MaxImageBytes
	for _, l := range layers {
		if err := measureLayer(ctx, tmpDir, l, &remaining); err != nil {
			return fmt.Errorf("layer %s: %w", l.Digest, err)
		}
		if remaining < 0 {
			return limitErrorf("image expands past the limit of %d bytes (--max-image-bytes)", lim.MaxImageBytes)
		}
	}
	return nil
}

// entryCost is what each file or directory is charged on top of its content: a
// file system block, so that millions of empty ones count for something too.
const entryCost = 4096

// measureLayer takes what l expands to off remaining, and stops reading once
// that is negative.
func measureLayer(ctx context.Context, tmpDir string, l layer, remaining *int64) error {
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
		zr, err := newZstdReader(f)
		if err != nil {
			return fmt.Errorf("open zstd: %w", err)
		}
		defer zr.Close()
		stream = zr
	default:
		return fmt.Errorf("cannot unpack a layer of type %q", l.MediaType)
	}

	tr := tar.NewReader(ctxReader{ctx, stream})
	var previous []string
	for *remaining >= 0 {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		var added int
		previous, added = pathElements(previous, hdr.Name)
		*remaining -= int64(added) * entryCost
		for _, v := range hdr.PAXRecords {
			*remaining -= int64(len(v))
		}
		n, err := io.Copy(io.Discard, io.LimitReader(tr, max(*remaining, 0)+1))
		if err != nil {
			return fmt.Errorf("read %s: %w", hdr.Name, err)
		}
		*remaining -= n
	}
	return nil
}

// pathElements splits an entry's name, and counts what the entry adds: itself,
// and the parent directories it does not share with the previous entry, since
// extracting it creates those too. Archives list siblings together, so this is
// close to the real count without remembering every path. It can count a
// directory twice in an archive that jumps around, never too few.
func pathElements(previous []string, name string) (path []string, added int) {
	path = strings.Split(filepath.Clean("/" + name)[1:], "/")
	shared := 0
	for shared < len(path)-1 && shared < len(previous) && path[shared] == previous[shared] {
		shared++
	}
	return path, len(path) - shared
}

// newZstdReader caps the window, which is memory the decoder allocates because
// a frame header says so: up to 512 MiB for a blob of a few KiB. 128 MiB is
// what the zstd tool needs at its highest level.
func newZstdReader(r io.Reader) (*zstd.Decoder, error) {
	return zstd.NewReader(r, zstd.WithDecoderMaxWindow(128<<20))
}

func runUmoci(ctx context.Context, tmpDir, imageDir string) error {
	args := []string{"--log", "error", "raw", "unpack", "--rootless", "--image", tmpDir, imageDir}
	cmd := exec.CommandContext(ctx, "umoci", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("umoci failed: %w\n%s", err, out)
	}
	if len(out) > 0 {
		log.Printf("umoci: %s", out)
	}
	return nil
}

// CopyFiles copies all regular files from srcDir to destDir, bounded by lim
// the same way extraction is: the copy path handles blobs that are not
// archives, but "not an archive" is not a reason to write unbounded content.
// A zero-value lim resolves to the defaults. Exported for testing.
func CopyFiles(ctx context.Context, srcDir, destDir string, lim Limits) error {
	lim = lim.withDefaults()

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return fmt.Errorf("create dest dir: %w", err)
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("read src dir: %w", err)
	}

	var copied int
	var total int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		copied++
		if copied > lim.MaxEntries {
			return limitErrorf("more than %d files to copy (--max-entries)", lim.MaxEntries)
		}

		src, err := os.Open(filepath.Join(srcDir, entry.Name()))
		if err != nil {
			return err
		}
		dstPath := filepath.Join(destDir, entry.Name())
		dst, err := os.Create(dstPath)
		if err != nil {
			src.Close()
			return err
		}

		// Same shape as extraction: read one byte past whichever limit binds
		// first, so an over-large file is caught without being written whole.
		allowed := lim.MaxFileBytes
		if remaining := lim.MaxTotalBytes - total; remaining < allowed {
			allowed = remaining
		}
		n, copyErr := io.Copy(dst, io.LimitReader(ctxReader{ctx, src}, allowed+1))
		src.Close()
		if copyErr == nil {
			copyErr = dst.Sync()
		}
		if closeErr := dst.Close(); copyErr == nil {
			copyErr = closeErr
		}
		if copyErr != nil {
			return copyErr
		}
		switch {
		case n > lim.MaxFileBytes:
			return limitErrorf("file %s exceeds the %d byte limit for a single file (--max-file-bytes)",
				entry.Name(), lim.MaxFileBytes)
		case total+n > lim.MaxTotalBytes:
			return limitErrorf("copied files expand past the %d byte total limit (--max-total-bytes)",
				lim.MaxTotalBytes)
		}
		total += n

		log.Printf("copied %s", entry.Name())
	}
	return nil
}

// ctxReader stops a copy once ctx is done. File I/O does not look at a context,
// so without this --timeout and Ctrl-C would do nothing during extraction.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// Compression handling.
//
// The compression is detected from the bytes rather than from the layer's
// media type: a mislabelled layer still extracts, and the error for something
// genuinely unsupported names what was actually found. OCI allows +gzip,
// +zstd and uncompressed tar layers.
type compressionKind int

const (
	compressionUnknown compressionKind = iota
	compressionGzip
	compressionZstd
	compressionNone // uncompressed tar
)

func (c compressionKind) String() string {
	switch c {
	case compressionGzip:
		return "gzip"
	case compressionZstd:
		return "zstd"
	case compressionNone:
		return "uncompressed tar"
	default:
		return "unrecognised"
	}
}

var (
	magicGzip = []byte{0x1f, 0x8b}
	magicZstd = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// sniffCompression peeks at br without consuming it.
func sniffCompression(br *bufio.Reader) ([]byte, compressionKind) {
	// 262 covers the ustar magic at offset 257 in a tar header
	head, _ := br.Peek(262)
	switch {
	case bytes.HasPrefix(head, magicGzip):
		return head, compressionGzip
	case bytes.HasPrefix(head, magicZstd):
		return head, compressionZstd
	case len(head) >= 262 && bytes.HasPrefix(head[257:262], []byte("ustar")):
		return head, compressionNone
	default:
		return head, compressionUnknown
	}
}

// tarStream returns the uncompressed tar stream from r, plus a function to
// release whatever decompressor it set up.
func tarStream(r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReader(r)
	head, kind := sniffCompression(br)

	switch kind {
	case compressionGzip:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("open gzip: %w", err)
		}
		return gz, func() { gz.Close() }, nil
	case compressionZstd:
		zr, err := newZstdReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("open zstd: %w", err)
		}
		return zr, zr.Close, nil
	case compressionNone:
		return br, func() {}, nil
	default:
		n := min(len(head), 4)
		return nil, nil, fmt.Errorf("unsupported layer compression: first bytes %x are not gzip, zstd or an uncompressed tar", head[:n])
	}
}

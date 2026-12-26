package unpacker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// tarEntry describes one regular file to place in a test archive.
type tarEntry struct {
	name string
	mode int64
	body []byte
}

// makeTarGzEntries writes an in-memory .tar.gz containing entries and returns its path.
func makeTarGzEntries(t *testing.T, entries ...tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0644
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.CreateTemp(t.TempDir(), "*.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}

// makeTarGz creates an in-memory .tar.gz with a single file.
func makeTarGz(t *testing.T, filename, content string) string {
	t.Helper()
	return makeTarGzEntries(t, tarEntry{name: filename, body: []byte(content)})
}

func TestExtractTar(t *testing.T) {
	tarPath := makeTarGz(t, "hello.txt", "hello world")
	destDir := t.TempDir()

	// zero-value Limits: every field falls back to its default
	if err := ExtractTar(context.Background(), tarPath, destDir, Limits{}); err != nil {
		t.Fatalf("ExtractTar: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(destDir, "hello.txt"))
	if err != nil {
		t.Fatalf("read extracted file: %v", err)
	}
	if string(got) != "hello world" {
		t.Errorf("expected 'hello world', got %q", got)
	}
}

func TestCopyFiles(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a.txt"), []byte("aaa"), 0644)
	os.WriteFile(filepath.Join(src, "b.txt"), []byte("bbb"), 0644)

	dest := t.TempDir()
	if err := CopyFiles(context.Background(), src, dest, Limits{}); err != nil {
		t.Fatalf("CopyFiles: %v", err)
	}

	for _, name := range []string{"a.txt", "b.txt"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err != nil {
			t.Errorf("expected %s in dest, got: %v", name, err)
		}
	}
}

func TestExtractTar_PathTraversal(t *testing.T) {
	tarPath := makeTarGzEntries(t, tarEntry{name: "../escape.txt", body: []byte("bad")})

	err := ExtractTar(context.Background(), tarPath, t.TempDir(), Limits{})
	if err == nil {
		t.Error("expected path traversal error, got nil")
	}
}

// A .tar.gz declares nothing trustworthy about how far it expands, so these
// cover the three ways an archive can try to fill the disk. Each limit is set
// small so the test stays fast; the production defaults are much larger.

func TestExtractTar_RejectsOversizedFile(t *testing.T) {
	const limit = 1000
	tarPath := makeTarGzEntries(t, tarEntry{name: "big.bin", body: bytes.Repeat([]byte("A"), 5000)})
	destDir := t.TempDir()

	err := ExtractTar(context.Background(), tarPath, destDir, Limits{
		MaxFileBytes:  limit,
		MaxTotalBytes: 1 << 20,
		MaxEntries:    10,
	})
	if err == nil {
		t.Fatal("expected an error for a file over the single-file limit")
	}
	if !strings.Contains(err.Error(), "--max-file-bytes") {
		t.Errorf("error = %q, want it to name --max-file-bytes", err)
	}

	// the oversized entry must not have been written out in full
	if fi, statErr := os.Stat(filepath.Join(destDir, "big.bin")); statErr == nil && fi.Size() > limit+1 {
		t.Errorf("wrote %d bytes for an entry limited to %d", fi.Size(), limit)
	}
}

func TestExtractTar_RejectsOversizedTotal(t *testing.T) {
	// each entry is within the per-file limit; only the sum is over
	tarPath := makeTarGzEntries(t,
		tarEntry{name: "a.bin", body: bytes.Repeat([]byte("A"), 400)},
		tarEntry{name: "b.bin", body: bytes.Repeat([]byte("B"), 400)},
		tarEntry{name: "c.bin", body: bytes.Repeat([]byte("C"), 400)},
	)

	err := ExtractTar(context.Background(), tarPath, t.TempDir(), Limits{
		MaxFileBytes:  1000,
		MaxTotalBytes: 1000,
		MaxEntries:    10,
	})
	if err == nil {
		t.Fatal("expected an error for an archive over the total limit")
	}
	if !strings.Contains(err.Error(), "--max-total-bytes") {
		t.Errorf("error = %q, want it to name --max-total-bytes", err)
	}
}

func TestExtractTar_RejectsTooManyEntries(t *testing.T) {
	var entries []tarEntry
	for i := range 6 {
		entries = append(entries, tarEntry{name: fmt.Sprintf("f%d.txt", i), body: []byte("x")})
	}
	tarPath := makeTarGzEntries(t, entries...)

	err := ExtractTar(context.Background(), tarPath, t.TempDir(), Limits{
		MaxFileBytes:  1 << 20,
		MaxTotalBytes: 1 << 20,
		MaxEntries:    3,
	})
	if err == nil {
		t.Fatal("expected an error for an archive over the entry limit")
	}
	if !strings.Contains(err.Error(), "--max-entries") {
		t.Errorf("error = %q, want it to name --max-entries", err)
	}
}

// TestExtractTar_StripsSpecialModeBits guards against an archive planting a
// setuid file.
//
// Two things make this assertion easy to write so that it can never fail:
//   - the entry is empty on purpose. Linux clears S_ISUID when an unprivileged
//     process writes to a file, so an entry with content loses the bit to the
//     kernel and the test would pass even with the masking removed.
//   - it only bites on Linux, where unpacker actually runs and CI builds.
//     macOS drops S_ISUID on create, so this passes there either way.
//
// Verified by removing the mask and watching this fail in a Linux container.
func TestExtractTar_StripsSpecialModeBits(t *testing.T) {
	tarPath := makeTarGzEntries(t, tarEntry{name: "rooted", mode: 0o4755})
	destDir := t.TempDir()

	if err := ExtractTar(context.Background(), tarPath, destDir, Limits{}); err != nil {
		t.Fatalf("ExtractTar: %v", err)
	}

	fi, err := os.Stat(filepath.Join(destDir, "rooted"))
	if err != nil {
		t.Fatalf("stat extracted file: %v", err)
	}
	if special := fi.Mode() & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky); special != 0 {
		t.Errorf("extracted mode %v kept special bits %v, want them stripped", fi.Mode(), special)
	}
	if perm := fi.Mode().Perm(); perm&0o111 == 0 {
		t.Errorf("extracted mode %v lost its permission bits entirely", fi.Mode())
	}
}

// stageArtifact writes a manifest.json and the matching blobs into a fresh
// output dir, the way Pull would leave them for Unpack.
func stageArtifact(t *testing.T, layers []map[string]any, blobs map[string]string) string {
	t.Helper()
	outputDir := t.TempDir()
	tmpDir := filepath.Join(outputDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, tarPath := range blobs {
		data, err := os.ReadFile(tarPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := json.Marshal(map[string]any{"layers": layers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outputDir, "manifest.json"), manifest, 0644); err != nil {
		t.Fatal(err)
	}
	return outputDir
}

func fluxLayer(title string) map[string]any {
	return map[string]any{
		"mediaType":   "application/vnd.cncf.flux.content.v1.tar+gzip",
		"digest":      "sha256:" + strings.Repeat("a", 64),
		"annotations": map[string]string{"org.opencontainers.image.title": title},
	}
}

// TestUnpack_ExtractsEveryMatchingLayer is a regression test for silent content
// loss: only the first layer used to be extracted, so a multi-blob artifact
// lost everything after it — with no error and a zero exit code.
func TestUnpack_ExtractsEveryMatchingLayer(t *testing.T) {
	one := makeTarGzEntries(t, tarEntry{name: "first.txt", body: []byte("from layer one")})
	two := makeTarGzEntries(t, tarEntry{name: "second.txt", body: []byte("from layer two")})

	l1, l2 := fluxLayer("layer1.tgz"), fluxLayer("layer2.tgz")
	l2["digest"] = "sha256:" + strings.Repeat("b", 64)

	outputDir := stageArtifact(t, []map[string]any{l1, l2},
		map[string]string{"layer1.tgz": one, "layer2.tgz": two})

	cfg := &Config{OutputDir: outputDir, AllowedTypes: []string{"flux", "helm"}}
	if _, err := Unpack(context.Background(), cfg); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	for name, want := range map[string]string{
		"first.txt":  "from layer one",
		"second.txt": "from layer two",
	} {
		got, err := os.ReadFile(filepath.Join(outputDir, "image", name))
		if err != nil {
			t.Errorf("%s missing from image/: %v", name, err)
			continue
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestUnpack_LaterLayerWins(t *testing.T) {
	one := makeTarGzEntries(t, tarEntry{name: "shared.txt", body: []byte("old")})
	two := makeTarGzEntries(t, tarEntry{name: "shared.txt", body: []byte("new")})

	l1, l2 := fluxLayer("layer1.tgz"), fluxLayer("layer2.tgz")
	l2["digest"] = "sha256:" + strings.Repeat("b", 64)

	outputDir := stageArtifact(t, []map[string]any{l1, l2},
		map[string]string{"layer1.tgz": one, "layer2.tgz": two})

	cfg := &Config{OutputDir: outputDir, AllowedTypes: []string{"flux"}}
	if _, err := Unpack(context.Background(), cfg); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(outputDir, "image", "shared.txt"))
	if err != nil {
		t.Fatalf("read shared.txt: %v", err)
	}
	if string(got) != "new" {
		t.Errorf("shared.txt = %q, want the later layer's %q", got, "new")
	}
}

// The total-bytes budget covers the artifact, not each layer: two layers that
// each fit must still fail together when their sum does not.
func TestUnpack_TotalLimitIsSharedAcrossLayers(t *testing.T) {
	one := makeTarGzEntries(t, tarEntry{name: "a.bin", body: bytes.Repeat([]byte("A"), 400)})
	two := makeTarGzEntries(t, tarEntry{name: "b.bin", body: bytes.Repeat([]byte("B"), 400)})

	l1, l2 := fluxLayer("layer1.tgz"), fluxLayer("layer2.tgz")
	l2["digest"] = "sha256:" + strings.Repeat("b", 64)

	outputDir := stageArtifact(t, []map[string]any{l1, l2},
		map[string]string{"layer1.tgz": one, "layer2.tgz": two})

	cfg := &Config{
		OutputDir:    outputDir,
		AllowedTypes: []string{"flux"},
		Limits:       Limits{MaxTotalBytes: 600, MaxFileBytes: 500, MaxEntries: 10},
	}
	_, err := Unpack(context.Background(), cfg)
	if err == nil {
		t.Fatal("expected the shared byte budget to be exceeded across two layers")
	}
	if !strings.Contains(err.Error(), "--max-total-bytes") {
		t.Errorf("error = %q, want it to name --max-total-bytes", err)
	}
}

func TestAllowedMediaTypeMatching(t *testing.T) {
	const fluxType = "application/vnd.cncf.flux.content.v1.tar+gzip"
	const helmType = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

	for _, tc := range []struct {
		name      string
		mediaType string
		allowed   []string
		want      bool
	}{
		{"short name matches a component", fluxType, []string{"flux", "helm"}, true},
		{"short name matches the other component", helmType, []string{"flux", "helm"}, true},
		{"non-matching short name", fluxType, []string{"helm"}, false},
		{"full media type matches exactly", helmType, []string{helmType}, true},
		{"full media type must match in full", helmType, []string{fluxType}, false},
		// the substring test used to accept this
		{"component boundaries are respected", "application/vnd.example.nothelm.v1+json", []string{"helm"}, false},
		{"docker layer is not a flux artifact", "application/vnd.docker.image.rootfs.diff.tar.gzip", []string{"flux", "helm"}, false},
		{"empty allowlist matches nothing", fluxType, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowedMediaType(tc.mediaType, tc.allowed); got != tc.want {
				t.Errorf("allowedMediaType(%q, %v) = %v, want %v", tc.mediaType, tc.allowed, got, tc.want)
			}
		})
	}
}

// TestUnpack_FailureLeavesNoImageDir: a partially extracted tree used to stay
// on disk after a failed run, so a consumer reading the directory rather than
// the exit code saw a truncated artifact as a complete one.
func TestUnpack_FailureLeavesNoImageDir(t *testing.T) {
	one := makeTarGzEntries(t, tarEntry{name: "a.bin", body: bytes.Repeat([]byte("A"), 400)})
	two := makeTarGzEntries(t, tarEntry{name: "b.bin", body: bytes.Repeat([]byte("B"), 400)})

	l1, l2 := fluxLayer("layer1.tgz"), fluxLayer("layer2.tgz")
	l2["digest"] = "sha256:" + strings.Repeat("b", 64)

	outputDir := stageArtifact(t, []map[string]any{l1, l2},
		map[string]string{"layer1.tgz": one, "layer2.tgz": two})

	cfg := &Config{
		OutputDir:    outputDir,
		AllowedTypes: []string{"flux"},
		Limits:       Limits{MaxTotalBytes: 600, MaxFileBytes: 500, MaxEntries: 10},
	}
	if _, err := Unpack(context.Background(), cfg); err == nil {
		t.Fatal("expected the extraction to fail")
	}

	if _, err := os.Stat(filepath.Join(outputDir, "image")); !os.IsNotExist(err) {
		t.Errorf("image/ exists after a failed unpack: %v", err)
	}
	// staging must not be left behind either
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "staging") {
			t.Errorf("staging directory %q left behind", e.Name())
		}
	}
}

// A successful run must still replace whatever a previous run left.
func TestUnpack_ReplacesPreviousOutput(t *testing.T) {
	tarPath := makeTarGzEntries(t, tarEntry{name: "current.txt", body: []byte("current")})
	outputDir := stageArtifact(t, []map[string]any{fluxLayer("layer1.tgz")},
		map[string]string{"layer1.tgz": tarPath})

	stale := filepath.Join(outputDir, "image")
	if err := os.MkdirAll(stale, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "stale.txt"), []byte("old run"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{OutputDir: outputDir, AllowedTypes: []string{"flux"}}
	if _, err := Unpack(context.Background(), cfg); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	if _, err := os.Stat(filepath.Join(stale, "stale.txt")); !os.IsNotExist(err) {
		t.Error("output from the previous run survived into image/")
	}
	if _, err := os.Stat(filepath.Join(stale, "current.txt")); err != nil {
		t.Errorf("current run's output missing: %v", err)
	}
}

func TestCopyFiles_RespectsLimits(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "big.bin"), bytes.Repeat([]byte("A"), 5000), 0644); err != nil {
		t.Fatal(err)
	}

	err := CopyFiles(context.Background(), src, t.TempDir(), Limits{MaxFileBytes: 1000, MaxTotalBytes: 1 << 20, MaxEntries: 10})
	if err == nil {
		t.Fatal("expected the per-file limit to be enforced")
	}
	if !strings.Contains(err.Error(), "--max-file-bytes") {
		t.Errorf("error = %q, want it to name --max-file-bytes", err)
	}

	// and the total across several files
	src2 := t.TempDir()
	for _, name := range []string{"a.bin", "b.bin", "c.bin"} {
		if err := os.WriteFile(filepath.Join(src2, name), bytes.Repeat([]byte("B"), 400), 0644); err != nil {
			t.Fatal(err)
		}
	}
	err = CopyFiles(context.Background(), src2, t.TempDir(), Limits{MaxFileBytes: 1000, MaxTotalBytes: 1000, MaxEntries: 10})
	if err == nil {
		t.Fatal("expected the total limit to be enforced")
	}
	if !strings.Contains(err.Error(), "--max-total-bytes") {
		t.Errorf("error = %q, want it to name --max-total-bytes", err)
	}
}

// makeTarEntries writes a tar built with the given compression and returns its
// path. compress is "gzip", "zstd" or "none".
func makeTarCompressed(t *testing.T, compress string, entries ...tarEntry) string {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0644
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: mode, Size: int64(len(e.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	switch compress {
	case "gzip":
		gz := gzip.NewWriter(&out)
		if _, err := gz.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	case "zstd":
		zw, err := zstd.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	case "none":
		out = raw
	default:
		t.Fatalf("unknown compression %q", compress)
	}

	f, err := os.CreateTemp(t.TempDir(), "*.tar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}

// OCI allows +gzip, +zstd and uncompressed tar layers; only gzip used to work,
// and anything else failed with a confusing "open gzip" error.
func TestExtractTar_SupportedCompressions(t *testing.T) {
	for _, compress := range []string{"gzip", "zstd", "none"} {
		t.Run(compress, func(t *testing.T) {
			tarPath := makeTarCompressed(t, compress, tarEntry{name: "hello.txt", body: []byte("hello " + compress)})
			destDir := t.TempDir()

			if err := ExtractTar(context.Background(), tarPath, destDir, Limits{}); err != nil {
				t.Fatalf("ExtractTar(%s): %v", compress, err)
			}
			got, err := os.ReadFile(filepath.Join(destDir, "hello.txt"))
			if err != nil {
				t.Fatalf("read extracted file: %v", err)
			}
			if want := "hello " + compress; string(got) != want {
				t.Errorf("content = %q, want %q", got, want)
			}
		})
	}
}

func TestExtractTar_UnsupportedCompressionIsNamed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob.bin")
	// bzip2 magic — a real compression this package does not handle
	if err := os.WriteFile(path, append([]byte("BZh9"), bytes.Repeat([]byte{0}, 512)...), 0644); err != nil {
		t.Fatal(err)
	}

	err := ExtractTar(context.Background(), path, t.TempDir(), Limits{})
	if err == nil {
		t.Fatal("expected an error for an unsupported compression")
	}
	if !strings.Contains(err.Error(), "unsupported layer compression") {
		t.Errorf("error = %q, want it to name the unsupported compression", err)
	}
	if strings.Contains(err.Error(), "open gzip") {
		t.Errorf("error = %q, want it to not blame gzip", err)
	}
}

// Link and device entries are refused by construction, not by validation:
// there is no moment between checking a link target and acting on it, because
// the link is never created. That is what kept unpacker clear of the 2026
// extraction CVEs, so it gets a test to stop a refactor restoring "support".
func TestExtractTar_SkipsLinkAndDeviceEntries(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	headers := []*tar.Header{
		{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: outside, Mode: 0777},
		{Name: "up", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd", Mode: 0777},
		{Name: "hard", Typeflag: tar.TypeLink, Linkname: "../outside.txt", Mode: 0644},
		{Name: "pipe", Typeflag: tar.TypeFifo, Mode: 0644},
		{Name: "disk", Typeflag: tar.TypeBlock, Mode: 0644, Devmajor: 8, Devminor: 0},
		{Name: "real.txt", Typeflag: tar.TypeReg, Mode: 0644, Size: 2},
	}
	for _, h := range headers {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, closer := range []func() error{tw.Close, gz.Close} {
		if err := closer(); err != nil {
			t.Fatal(err)
		}
	}
	tarPath := filepath.Join(t.TempDir(), "links.tar.gz")
	if err := os.WriteFile(tarPath, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	destDir := t.TempDir()
	if err := ExtractTar(context.Background(), tarPath, destDir, Limits{MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, MaxEntries: 100}); err != nil {
		t.Fatalf("unsupported entries should be skipped, not fatal: %v", err)
	}

	// Lstat, not Stat: a dangling symlink Stats as absent and would pass.
	for _, name := range []string{"escape", "up", "hard", "pipe", "disk"} {
		if _, err := os.Lstat(filepath.Join(destDir, name)); !os.IsNotExist(err) {
			t.Errorf("%s: want not created, Lstat err = %v", name, err)
		}
	}
	// The regular file still lands — skipping is per-entry, not per-archive.
	if body, err := os.ReadFile(filepath.Join(destDir, "real.txt")); err != nil || string(body) != "ok" {
		t.Errorf("real.txt = %q, %v; want the regular entry extracted", body, err)
	}
	// A hardlink resolved against the process CWD is the CVE-2026-50163 shape.
	if body, err := os.ReadFile(outside); err != nil || string(body) != "untouched" {
		t.Errorf("file outside destDir = %q, %v; want it untouched", body, err)
	}
}

// Perm() drops the dangerous bits; this covers the merely awkward ones an
// archive can otherwise reproduce faithfully.
func TestExtractTar_ClampsAwkwardModes(t *testing.T) {
	tarPath := makeTarGzEntries(t,
		tarEntry{name: "world-writable.txt", mode: 0666, body: []byte("x")},
		tarEntry{name: "unreadable.txt", mode: 0000, body: []byte("y")},
	)
	destDir := t.TempDir()
	if err := ExtractTar(context.Background(), tarPath, destDir, Limits{}); err != nil {
		t.Fatalf("ExtractTar: %v", err)
	}

	cases := map[string]struct{ forbidden, required os.FileMode }{
		"world-writable.txt": {forbidden: 0o022},
		"unreadable.txt":     {required: 0o400},
	}
	for name, want := range cases {
		info, err := os.Stat(filepath.Join(destDir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := info.Mode().Perm()
		if want.forbidden != 0 && got&want.forbidden != 0 {
			t.Errorf("%s mode = %04o, want no %04o bits", name, got, want.forbidden)
		}
		if want.required != 0 && got&want.required != want.required {
			t.Errorf("%s mode = %04o, want at least %04o", name, got, want.required)
		}
	}
}

// A 0777 directory in an archive should not produce one on disk.
func TestExtractTar_ClampsDirectoryModes(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "wide/", Typeflag: tar.TypeDir, Mode: 0777}); err != nil {
		t.Fatal(err)
	}
	for _, closer := range []func() error{tw.Close, gz.Close} {
		if err := closer(); err != nil {
			t.Fatal(err)
		}
	}
	tarPath := filepath.Join(t.TempDir(), "dir.tar.gz")
	if err := os.WriteFile(tarPath, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	destDir := t.TempDir()
	if err := ExtractTar(context.Background(), tarPath, destDir, Limits{}); err != nil {
		t.Fatalf("ExtractTar: %v", err)
	}
	info, err := os.Stat(filepath.Join(destDir, "wide"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got&0o022 != 0 {
		t.Errorf("directory mode = %04o, want no group/world write", got)
	}
}

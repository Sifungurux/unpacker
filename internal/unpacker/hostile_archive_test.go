package unpacker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// One name creates every directory on the way to it.
func TestExtractTar_CountsImpliedDirectories(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := range 20 {
		name := fmt.Sprintf("%d/%sf", i, strings.Repeat("d/", 100))
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644}); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	src, dest := filepath.Join(t.TempDir(), "x.tgz"), t.TempDir()
	if err := os.WriteFile(src, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	err := ExtractTar(context.Background(), src, dest, Limits{MaxEntries: 200})
	created := -1                                                                            // dest itself
	filepath.WalkDir(dest, func(string, fs.DirEntry, error) error { created++; return nil }) //nolint:errcheck // counting
	if !errors.Is(err, ErrLimit) || created > 200 {
		t.Errorf("created %d paths with a limit of 200, error %v", created, err)
	}
}

// Which file sorts first is up to the registry, so it must not decide whether
// a matching archive is unpacked or copied as it is.
func TestUnpack_FirstFileDoesNotDecideTheRoute(t *testing.T) {
	manifest, blobs := artifactOf(t,
		testLayer{title: "!readme", content: []byte("hello")},
		testLayer{title: "chart.tgz", content: tarGzBytes(t, "inside.txt", "content")})
	cfg, _ := orasTestConfig(t, hostileRegistry(t, manifest, blobs)+"/test/route:v1")
	cfg.AllowedTypes = []string{"flux"}
	if _, err := Pull(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// Both layers claim to be archives and one is not, so this is an error.
	if _, err := Unpack(context.Background(), cfg); err == nil {
		t.Error("an archive was published without being unpacked, and reported as success")
	}
}

// The window is memory the decoder allocates because a header said so.
func TestTarStream_RefusesAHugeZstdWindow(t *testing.T) {
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf, zstd.WithWindowSize(zstd.MaxWindowSize), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	w.Write(tarOf(t, 1, []byte("x"))) //nolint:errcheck // in memory
	w.Flush()                         //nolint:errcheck // so the header states a window and not a size
	w.Close()
	src := filepath.Join(t.TempDir(), "x.tar.zst")
	if err := os.WriteFile(src, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTar(context.Background(), src, t.TempDir(), Limits{}); !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Errorf("error = %v, want the window refused", err)
	}
}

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

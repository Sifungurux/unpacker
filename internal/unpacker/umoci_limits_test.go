package unpacker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func tarOf(t *testing.T, headers int, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range headers {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("f%d", i), Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pullImage pushes a real image with the given layers and pulls it, leaving
// the output dir ready for Unpack to route to umoci.
func pullImage(t *testing.T, layerTars ...[]byte) *Config {
	t.Helper()
	img := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), types.OCIConfigJSON)
	for i, raw := range layerTars {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("layer%d.tar", i))
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
		l, err := tarball.LayerFromFile(path, tarball.WithCompressionLevel(gzip.BestCompression), tarball.WithMediaType(types.OCILayer))
		if err != nil {
			t.Fatal(err)
		}
		if img, err = mutate.AppendLayers(img, l); err != nil {
			t.Fatal(err)
		}
	}
	ref := startRegistry(t, "") + "/test/image:v1"
	if err := crane.Push(img, ref); err != nil {
		t.Fatal(err)
	}
	cfg, _ := orasTestConfig(t, ref)
	if _, err := Pull(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// umoci does its own unpacking and has no limits, so an image layer is
// measured before it is handed over. The declared sizes pass every check here:
// what these layers do is expand.
func TestUnpack_ImageLayersAreMeasuredBeforeUmoci(t *testing.T) {
	bomb := tarOf(t, 1, make([]byte, 8<<20)) // 8 MiB of zeros, a few KiB compressed
	small := tarOf(t, 1, make([]byte, 600<<10))
	for name, tc := range map[string]struct {
		layers [][]byte
		lim    Limits
	}{
		"one layer":           {[][]byte{bomb}, Limits{MaxImageBytes: 1 << 20}},
		"layers together":     {[][]byte{small, append(small, 0)}, Limits{MaxImageBytes: 1 << 20}},
		"a flood of no bytes": {[][]byte{tarOf(t, 300, nil)}, Limits{MaxImageBytes: 1 << 20}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := pullImage(t, tc.layers...)
			cfg.Limits = tc.lim
			if err := Unpack(context.Background(), cfg); !errors.Is(err, ErrLimit) {
				t.Errorf("error = %v, want a limit error", err)
			}
			if _, err := os.Stat(filepath.Join(cfg.OutputDir, "image")); !os.IsNotExist(err) {
				t.Error("image/ was published over the limit")
			}
		})
	}
}

// Measuring must not refuse what umoci accepts: an empty uncompressed tar has
// no magic number to recognise.
func TestUnpack_OrdinaryImageStillUnpacks(t *testing.T) {
	if _, err := exec.LookPath("umoci"); err != nil {
		t.Skip("needs umoci")
	}
	cfg := pullImage(t, tarOf(t, 2, []byte("hello")), tarOf(t, 0, nil))
	// The artifact limits do not apply: images are routinely larger.
	cfg.Limits = Limits{MaxTotalBytes: 1, MaxFileBytes: 1, MaxEntries: 1}
	if err := Unpack(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(cfg.OutputDir, "image", "f1")); string(got) != "hello" {
		t.Errorf("f1 = %q", got)
	}
}

// Same budget rule on the tar path: --max-entries bounds the artifact, so
// splitting it into layers must not multiply what is allowed.
func TestUnpack_EntryLimitIsSharedAcrossLayers(t *testing.T) {
	var layers []testLayer
	for i := range 2 {
		var gz bytes.Buffer
		w := gzip.NewWriter(&gz)
		w.Write(tarOf(t, 6+i, nil)) //nolint:errcheck // in memory
		w.Close()
		layers = append(layers, testLayer{title: fmt.Sprintf("l%d.tgz", i), content: gz.Bytes()})
	}
	m, blobs := artifactOf(t, layers...)
	cfg, _ := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/entries:v1")
	cfg.AllowedTypes = []string{"flux"}
	if _, err := Pull(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Limits = Limits{MaxEntries: 10}
	if err := Unpack(context.Background(), cfg); !errors.Is(err, ErrLimit) {
		t.Errorf("error = %v, want the --max-entries limit across layers", err)
	}
}

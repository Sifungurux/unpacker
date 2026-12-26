package main

import (
	"fmt"
	"strings"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/Sifungurux/unpacker/internal/unpacker"
)

func descriptor(mediaType string, d digest.Digest, size int) string {
	return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d}`, mediaType, d, size)
}

func manifestOf(configType string, config digest.Digest, configSize int, layers ...string) []byte {
	return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":%s,"layers":[%s]}`,
		ocispec.MediaTypeImageManifest, descriptor(configType, config, configSize), strings.Join(layers, ","))
}

func assertLimit(t *testing.T, err error) {
	t.Helper()
	if code := unpacker.ExitCode(err); code != unpacker.ExitLimit {
		t.Errorf("exit code = %d (%v), want %d", code, err, unpacker.ExitLimit)
	}
}

// Declared sizes do not bound this: the layers are empty. Each one costs a
// goroutine that parses the whole manifest again, none of it interruptible.
func TestCLI_LayerCountIsBounded(t *testing.T) {
	for _, configType := range []string{ocispec.MediaTypeImageConfig, "application/vnd.cncf.helm.config.v1+json"} {
		t.Run(configType, func(t *testing.T) {
			r := newLyingRegistry(t)
			config := []byte(`{"architecture":"amd64","os":"linux"}`)
			layer := descriptor(ocispec.MediaTypeImageLayer, r.blob(nil), 0)
			r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest,
				body: manifestOf(configType, r.blob(config), len(config), strings.Split(strings.Repeat(layer+"|", 1200)+layer, "|")...)}
			assertLimit(t, runCLI("-p", "-o", t.TempDir(), r.addr+"/a:v1"))
		})
	}
}

func TestCLI_ImageWithoutLayersIsRefused(t *testing.T) {
	r := newLyingRegistry(t)
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest,
		body: manifestOf(ocispec.MediaTypeImageConfig, r.blob(config), len(config))}
	out := t.TempDir()
	assertNoImage(t, out, runCLI("-p", "-o", out, r.addr+"/a:v1"))
}

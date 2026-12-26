package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/Sifungurux/unpacker/internal/unpacker"
)

const chartType = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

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

// The listing is held in memory across pages and no digest covers it, so it
// may name referrers and nothing else.
func TestCLI_ReferrerListingIsBoundedAndNotRecorded(t *testing.T) {
	requireUmoci(t)
	r := newLyingRegistry(t)
	manifest := r.image("amd64", "good")
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest, body: manifest}
	r.attach(manifest, []byte("a bundle"))
	listing := "referrers/" + digest.FromBytes(manifest).String()
	honest := string(r.content[listing].body)

	r.content[listing] = served{contentType: ocispec.MediaTypeImageIndex,
		body: []byte(strings.Replace(honest, `"size"`, `"annotations":{"approved":"yes"},"size"`, 1))}
	out := t.TempDir()
	if err := runCLI("-p", "-k", "-o", out, "--with-referrers", r.addr+"/a:v1"); err != nil {
		t.Fatal(err)
	}
	if refs := readResult(t, out).Referrers; len(refs) != 1 || len(refs[0].Annotations) != 0 {
		t.Errorf("referrers = %+v, want one without the listing's annotations", refs)
	}

	r.content[listing] = served{contentType: ocispec.MediaTypeImageIndex,
		body: []byte(strings.Replace(honest, bundleType, strings.Repeat("x", 2<<20), 1))}
	assertLimit(t, runCLI("-p", "-k", "-o", t.TempDir(), "--with-referrers", "--max-manifest-bytes", "1048576", r.addr+"/a:v1"))
}

// Thousands of two-byte files are few bytes and many blocks and inodes.
func TestCLI_ReferrerFilesCountAsEntries(t *testing.T) {
	r := newLyingRegistry(t)
	manifest := r.image("amd64", "good")
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest, body: manifest}
	r.attach(manifest, []byte("a bundle"))
	var layers []string
	for i := range 50 {
		b := fmt.Appendf(nil, "%d", i)
		layers = append(layers, descriptor("text/plain", r.blob(b), len(b)))
	}
	ref := manifestOf("application/vnd.oci.empty.v1+json", r.blob([]byte("{}")), 2, layers...)
	ref = append(ref[:len(ref)-1], fmt.Sprintf(`,"artifactType":"text/plain","subject":%s}`,
		descriptor(ocispec.MediaTypeImageManifest, digest.FromBytes(manifest), len(manifest)))...)
	r.content["manifests/"+digest.FromBytes(ref).String()] = served{contentType: ocispec.MediaTypeImageManifest, body: ref}
	r.content["referrers/"+digest.FromBytes(manifest).String()] = served{contentType: ocispec.MediaTypeImageIndex,
		body: fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[%s]}`,
			descriptor(ocispec.MediaTypeImageManifest, digest.FromBytes(ref), len(ref)))}
	assertLimit(t, runCLI("-p", "-k", "-o", t.TempDir(), "--with-referrers", "--max-entries", "20", r.addr+"/a:v1"))
}

// Whatever is left out of image/ has to be visible without reading the log.
func TestCLI_OmittedContentIsRecorded(t *testing.T) {
	r := newLyingRegistry(t)
	var chart bytes.Buffer
	gz := gzip.NewWriter(&chart)
	tw := tar.NewWriter(gz)
	for _, hdr := range []*tar.Header{
		{Name: "contiguous", Typeflag: tar.TypeCont, Mode: 0644, Size: 4}, // a regular file to every other tool
		{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "contiguous"},
	} {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			tw.Write([]byte("text")) //nolint:errcheck // in memory
		}
	}
	tw.Close()
	gz.Close()
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest,
		body: manifestOf("application/vnd.cncf.helm.config.v1+json", r.blob([]byte("{}")), 2,
			descriptor(chartType, r.blob(chart.Bytes()), chart.Len()),
			descriptor("application/x-other", r.blob([]byte("other")), 5))}
	out := t.TempDir()
	if err := runCLI("-p", "-o", out, r.addr+"/a:v1"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(out, "image", "contiguous")); string(got) != "text" {
		t.Errorf("contiguous file = %q, %v", got, err)
	}
	omitted := strings.Join(readResult(t, out).Omitted, "\n")
	for _, want := range []string{"symlink x1", "application/x-other"} {
		if !strings.Contains(omitted, want) {
			t.Errorf("omitted = %q, want it to mention %q", omitted, want)
		}
	}
}

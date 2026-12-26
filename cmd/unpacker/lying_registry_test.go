package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// lyingRegistry serves what a test puts in it, under whatever content type and
// digest header the test claims for it.
type lyingRegistry struct {
	addr    string
	content map[string]served
}

type served struct {
	contentType, digestHeader string
	body                      []byte
}

func newLyingRegistry(t *testing.T) *lyingRegistry {
	t.Helper()
	r := &lyingRegistry{content: map[string]served{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		s, ok := r.content[strings.TrimPrefix(q.URL.Path, "/v2/a/")]
		switch {
		case q.URL.Path == "/v2/":
		case !ok:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", s.contentType)
			if s.digestHeader != "" {
				w.Header().Set("Docker-Content-Digest", s.digestHeader)
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(s.body)))
			w.Write(s.body) //nolint:errcheck // test server
		}
	}))
	t.Cleanup(srv.Close)
	r.addr = srv.Listener.Addr().String()
	return r
}

func (r *lyingRegistry) blob(b []byte) digest.Digest {
	d := digest.FromBytes(b)
	r.content["blobs/"+d.String()] = served{contentType: "application/octet-stream", body: b}
	return d
}

// image stores an image with one file, who, and returns its manifest.
func (r *lyingRegistry) image(arch, who string) []byte {
	var layer, plain bytes.Buffer
	gz := gzip.NewWriter(&layer)
	tw := tar.NewWriter(&plain)
	tw.WriteHeader(&tar.Header{Name: "who", Mode: 0644, Size: int64(len(who))}) //nolint:errcheck // in memory
	tw.Write([]byte(who))                                                       //nolint:errcheck // in memory
	tw.Close()
	gz.Write(plain.Bytes()) //nolint:errcheck // in memory
	gz.Close()
	config := fmt.Appendf(nil, `{"architecture":%q,"os":"linux","rootfs":{"type":"layers","diff_ids":[%q]}}`,
		arch, digest.FromBytes(plain.Bytes()))
	return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`,
		ocispec.MediaTypeImageManifest, ocispec.MediaTypeImageConfig, r.blob(config), len(config),
		ocispec.MediaTypeImageLayerGzip, r.blob(layer.Bytes()), layer.Len())
}

func indexOf(manifest []byte) []byte {
	return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		ocispec.MediaTypeImageIndex, ocispec.MediaTypeImageManifest, digest.FromBytes(manifest), len(manifest))
}

func assertNoImage(t *testing.T, out string, err error) {
	t.Helper()
	if err == nil {
		t.Error("reported success")
	}
	if _, statErr := os.Stat(filepath.Join(out, "image")); !os.IsNotExist(statErr) {
		who, _ := os.ReadFile(filepath.Join(out, "image", "who"))
		t.Errorf("image/ was published, who = %q", who)
	}
}

// go-containerregistry believes the digest header on a schema 1 manifest, and
// for an entry of an index then ignores that it was schema 1. That let any
// manifest stand in for one that a pinned index names.
func TestCLI_PinnedIndexCannotBeGivenAnotherImage(t *testing.T) {
	r := newLyingRegistry(t)
	good, evil := r.image("amd64", "good"), r.image("amd64", "evil")
	index := indexOf(good)
	r.content["manifests/"+digest.FromBytes(index).String()] = served{contentType: ocispec.MediaTypeImageIndex, body: index}
	child := "manifests/" + digest.FromBytes(good).String()
	ref := r.addr + "/a@" + digest.FromBytes(index).String()

	r.content[child] = served{"application/vnd.docker.distribution.manifest.v1+prettyjws", digest.FromBytes(good).String(), evil}
	out := t.TempDir()
	assertNoImage(t, out, runCLI("-p", "-o", out, ref))

	r.content[child] = served{contentType: ocispec.MediaTypeImageManifest, body: good}
	if err := runCLI("-p", "-o", t.TempDir(), ref); err != nil {
		t.Errorf("the honest answer should work: %v", err)
	}
}

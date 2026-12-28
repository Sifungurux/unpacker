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
	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Sifungurux/unpacker/internal/unpacker"
)

const bundleType = unpacker.CosignBundleArtifactType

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

// attach lists bundle as a signature on subject.
func (r *lyingRegistry) attach(subject, bundle []byte) {
	m := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"artifactType":%q,"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":%q,"size":2},"layers":[{"mediaType":%q,"digest":%q,"size":%d}],"subject":{"mediaType":%q,"digest":%q,"size":%d}}`,
		ocispec.MediaTypeImageManifest, bundleType, r.blob([]byte("{}")), bundleType, r.blob(bundle), len(bundle),
		ocispec.MediaTypeImageManifest, digest.FromBytes(subject), len(subject))
	r.content["manifests/"+digest.FromBytes(m).String()] = served{contentType: ocispec.MediaTypeImageManifest, body: m}
	r.content["referrers/"+digest.FromBytes(subject).String()] = served{contentType: ocispec.MediaTypeImageIndex,
		body: fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"artifactType":%q}]}`,
			ocispec.MediaTypeImageManifest, digest.FromBytes(m), len(m), bundleType)}
}

func signWithKey(t *testing.T, data []byte) (bundle []byte, keyPath string) {
	t.Helper()
	pair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := sign.Bundle(&sign.PlainData{Data: data}, pair, sign.BundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if bundle, err = protojson.Marshal(pb); err != nil {
		t.Fatal(err)
	}
	pem, err := pair.GetPublicKeyPem()
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(keyPath, []byte(pem), 0644); err != nil {
		t.Fatal(err)
	}
	return bundle, keyPath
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
	requireUmoci(t)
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

// No digest covers the content type. A signed index labelled as a manifest has
// no layers, which used to be unpacked into an empty, verified image/.
func TestCLI_MislabelledIndexIsNotAnEmptyArtifact(t *testing.T) {
	for _, contentType := range []string{ocispec.MediaTypeImageManifest, "application/json",
		"application/vnd.docker.distribution.manifest.v2+json"} {
		t.Run(contentType, func(t *testing.T) {
			r := newLyingRegistry(t)
			index := indexOf(r.image("amd64", "good"))
			bundle, key := signWithKey(t, index)
			r.attach(index, bundle)
			r.content["manifests/v1"] = served{contentType: contentType, body: index}
			r.content["manifests/"+digest.FromBytes(index).String()] = r.content["manifests/v1"]
			out := t.TempDir()
			assertNoImage(t, out, runCLI("-p", "-k", "-o", out, "--verify-cosign-key", key, r.addr+"/a:v1"))
		})
	}
}

// Asked for arm64, a registry can answer with a lone amd64 manifest.
func TestCLI_PlatformIsCheckedWithoutAnIndex(t *testing.T) {
	requireUmoci(t)
	r := newLyingRegistry(t)
	manifest := r.image("amd64", "amd64")
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest, body: manifest}
	out := t.TempDir()
	assertNoImage(t, out, runCLI("-p", "-o", out, "--platform", "linux/arm64", r.addr+"/a:v1"))
	if err := runCLI("-p", "-o", t.TempDir(), "--platform", "linux/amd64", r.addr+"/a:v1"); err != nil {
		t.Errorf("the right platform should work: %v", err)
	}
}

// Parsing a bundle takes about 50 times its size in memory, and it is parsed
// before anything about it has been verified.
func TestCLI_OversizedBundleIsNotParsed(t *testing.T) {
	r := newLyingRegistry(t)
	manifest := r.image("amd64", "good")
	_, key := signWithKey(t, manifest)
	r.attach(manifest, []byte(`{"mediaType":"`+bundleType+`","verificationMaterial":{"tlogEntries":[`+
		strings.Repeat("{},", 2_000_000)+`{}]}}`))
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest, body: manifest}
	out := t.TempDir()
	err := runCLI("-p", "-k", "-o", out, "--verify-cosign-key", key, r.addr+"/a:v1")
	assertNoImage(t, out, err)
	if err == nil || !strings.Contains(err.Error(), "--max-manifest-bytes") {
		t.Errorf("error = %v, want the size refused", err)
	}
	if code := unpacker.ExitCode(err); code != unpacker.ExitVerification {
		t.Errorf("exit code = %d, want %d", code, unpacker.ExitVerification)
	}
}

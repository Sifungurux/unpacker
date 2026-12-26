package unpacker

import (
	"bytes"
	"context"
	"encoding/json"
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

// hostileRegistry serves one OCI artifact whose manifest is exactly what the
// test says. A real registry validates what is pushed to it, and the point
// here is what happens when the registry is the one lying. Every blob request
// is answered with the content registered for its digest, else with "pwned".
func hostileRegistry(t *testing.T, manifest []byte, blobs map[string][]byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			w.Header().Set("Docker-Content-Digest", digest.FromBytes(manifest).String())
			w.Header().Set("Content-Length", fmt.Sprint(len(manifest)))
			w.Write(manifest) //nolint:errcheck // test server
			return
		}
		body, ok := blobs[filepath.Base(r.URL.Path)]
		if !ok {
			body = []byte("pwned")
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write(body) //nolint:errcheck // test server
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

type testLayer struct {
	title, digest string // an empty digest means the real one
	content       []byte
}

func artifactOf(t *testing.T, layers ...testLayer) ([]byte, map[string][]byte) {
	t.Helper()
	blobs := map[string][]byte{}
	var descs []map[string]any
	for _, l := range layers {
		dgst := l.digest
		if dgst == "" {
			dgst = digest.FromBytes(l.content).String()
			blobs[dgst] = l.content
		}
		d := map[string]any{
			"mediaType": "application/vnd.cncf.flux.content.v1.tar+gzip",
			"digest":    dgst,
			"size":      len(l.content),
		}
		if l.title != "" {
			d["annotations"] = map[string]string{ocispec.AnnotationTitle: l.title}
		}
		descs = append(descs, d)
	}
	m, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ocispec.MediaTypeImageManifest,
		"config":        ocispec.DescriptorEmptyJSON,
		"layers":        descs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, blobs
}

func tarGzBytes(t *testing.T, name, body string) []byte {
	t.Helper()
	data, err := os.ReadFile(makeTarGzEntries(t, tarEntry{name: name, body: []byte(body)}))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The title annotation comes from the registry. It used to be joined onto tmp/
// as it stood, so "../result.json" replaced the record a monitor reads to
// decide what it analysed.
func TestPull_TitleCannotEscapeTmp(t *testing.T) {
	for title, wantName := range map[string]string{
		"chart-1.0.0.tgz": "chart-1.0.0.tgz", // the good path keeps its exact name
		"../escaped.txt":  "escaped.txt",
		"../result.json":  "result.json",
		"/etc/passwd":     "passwd",
	} {
		t.Run(title, func(t *testing.T) {
			payload := tarGzBytes(t, "ok.txt", "payload")
			m, blobs := artifactOf(t, testLayer{title: title, content: payload})
			cfg, tmpDir := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/title:v1")
			cfg.AllowedTypes = []string{"flux"}

			const untouched = "the previous record"
			resultPath := filepath.Join(cfg.OutputDir, "result.json")
			if err := os.WriteFile(resultPath, []byte(untouched), 0644); err != nil {
				t.Fatal(err)
			}

			if _, err := pullWithOras(context.Background(), cfg, tmpDir); err != nil {
				t.Fatalf("pull: %v", err)
			}
			if got, _ := os.ReadFile(resultPath); string(got) != untouched {
				t.Errorf("result.json was overwritten by a layer blob")
			}
			if _, err := os.Stat(filepath.Join(cfg.OutputDir, "escaped.txt")); err == nil {
				t.Error("a blob was written outside tmp/")
			}
			if got, err := os.ReadFile(filepath.Join(tmpDir, wantName)); err != nil || !bytes.Equal(got, payload) {
				t.Errorf("tmp/%s does not hold the blob: %v", wantName, err)
			}
			// blobPath looks the blob up again by the same title
			if _, err := Unpack(context.Background(), cfg); err != nil {
				t.Fatalf("a pulled artifact should unpack: %v", err)
			}
			if got, _ := os.ReadFile(filepath.Join(cfg.OutputDir, "image", "ok.txt")); string(got) != "payload" {
				t.Errorf("ok.txt = %q", got)
			}
		})
	}
}

// The name falls back to the layer digest, which the registry supplies too.
// Some malformed digests also panic go-digest, and a panic writes no
// result.json and exits 2, which reads as "not found".
func TestPull_MalformedLayerDigestIsRefused(t *testing.T) {
	for _, dgst := range []string{
		"sha256:../escaped", "sha256:../result.json", "../escaped", "nocolon", "bogus:abcd", "sha256:abcd",
	} {
		for _, title := range []string{"", "layer.tgz"} {
			t.Run(dgst+"/"+title, func(t *testing.T) {
				m, blobs := artifactOf(t, testLayer{title: title, digest: dgst, content: []byte("pwned")})
				cfg, tmpDir := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/digest:v1")

				defer func() {
					if r := recover(); r != nil {
						t.Errorf("panicked on a registry-supplied digest: %v", r)
					}
				}()
				_, err := pullWithOras(context.Background(), cfg, tmpDir)
				if err == nil || !strings.Contains(err.Error(), "invalid digest") {
					t.Errorf("error = %v, want the digest named as invalid", err)
				}
				for _, dir := range []string{tmpDir, cfg.OutputDir} {
					entries, _ := os.ReadDir(dir)
					for _, e := range entries {
						if e.Name() != "tmp" && e.Name() != "manifest.json" {
							t.Errorf("%s was written for a refused layer", e.Name())
						}
					}
				}
			})
		}
	}
}

// Two titles can reduce to one name. Neither layer may replace the other, and
// Unpack has to find each layer's own content rather than the first one twice.
func TestPull_CollidingTitlesKeepBothLayers(t *testing.T) {
	first, second := tarGzBytes(t, "first.txt", "one"), tarGzBytes(t, "second.txt", "two")
	secondHex := digest.FromBytes(second).Encoded()
	for name, layers := range map[string][]testLayer{
		"same base name":        {{title: "a/x.tgz", content: first}, {title: "b/x.tgz", content: second}},
		"differs only in case":  {{title: "x.tgz", content: first}, {title: "X.tgz", content: second}},
		"title is a later hash": {{title: secondHex, content: first}, {content: second}},
		"title is an earlier hash": {
			{content: second}, {title: secondHex, content: first}},
	} {
		t.Run(name, func(t *testing.T) {
			m, blobs := artifactOf(t, layers...)
			cfg, tmpDir := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/collide:v1")
			cfg.AllowedTypes = []string{"flux"}
			if _, err := pullWithOras(context.Background(), cfg, tmpDir); err != nil {
				t.Fatalf("pull: %v", err)
			}
			if _, err := Unpack(context.Background(), cfg); err != nil {
				t.Fatalf("Unpack: %v", err)
			}
			for file, want := range map[string]string{"first.txt": "one", "second.txt": "two"} {
				if got, _ := os.ReadFile(filepath.Join(cfg.OutputDir, "image", file)); string(got) != want {
					t.Errorf("%s = %q, want %q", file, got, want)
				}
			}
		})
	}
}

// Same digest rule on the referrers path, where Encoded() names directories.
func TestDownloadReferrer_MalformedDigestIsRefused(t *testing.T) {
	subject := digest.FromString("subject")
	body, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ocispec.MediaTypeImageManifest,
		"config":        ocispec.DescriptorEmptyJSON,
		"subject":       ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: subject, Size: 1},
		"layers":        []map[string]any{{"mediaType": "text/plain", "digest": "nocolon", "size": 5}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := orasTestConfig(t, hostileRegistry(t, body, nil)+"/test/refdigest:v1")
	repo, err := newOrasRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, desc := range map[string]ocispec.Descriptor{
		"layer":   {MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromBytes(body), Size: int64(len(body))},
		"listing": {MediaType: ocispec.MediaTypeImageManifest, Digest: "nocolon", Size: 5},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panicked on a registry-supplied digest: %v", r)
				}
			}()
			_, err := downloadReferrer(context.Background(), repo, desc,
				filepath.Join(cfg.OutputDir, "referrers"), subject, nil)
			if err == nil || !strings.Contains(err.Error(), "invalid digest") {
				t.Errorf("error = %v, want the digest named as invalid", err)
			}
		})
	}
}

// A referrer's own manifest sits beside its layers, so "manifest.json" is a
// name a layer must not be able to take, and two layers must not share one.
func TestDownloadReferrer_LayersDoNotOverwriteEachOther(t *testing.T) {
	subject := digest.FromString("subject")
	blobs := map[string][]byte{}
	var descs []ocispec.Descriptor
	for _, l := range []testLayer{
		{title: "manifest.json", content: []byte("forged")},
		{title: "a/sbom.json", content: []byte("one")},
		{title: "b/sbom.json", content: []byte("two")},
	} {
		d := digest.FromBytes(l.content)
		blobs[d.String()] = l.content
		descs = append(descs, ocispec.Descriptor{MediaType: "text/plain", Digest: d, Size: int64(len(l.content)),
			Annotations: map[string]string{ocispec.AnnotationTitle: l.title}})
	}
	body, err := json.Marshal(ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: ocispec.DescriptorEmptyJSON,
		Layers: descs, Subject: &ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: subject, Size: 1}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := orasTestConfig(t, hostileRegistry(t, body, blobs)+"/test/refnames:v1")
	repo, err := newOrasRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := downloadReferrer(context.Background(), repo,
		ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromBytes(body), Size: int64(len(body))},
		filepath.Join(cfg.OutputDir, "referrers"), subject, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range ref.Files {
		data, _ := os.ReadFile(filepath.Join(cfg.OutputDir, ref.Path, f))
		got[string(data)] = true
	}
	for _, want := range []string{string(body), "forged", "one", "two"} {
		if !got[want] {
			t.Errorf("content %.20q is not on disk under any recorded name: %v", want, ref.Files)
		}
	}
}

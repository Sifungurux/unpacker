package unpacker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// One output directory per repository is how a monitor uses this. Anything a
// previous run left behind would be filed under this run's digest.
func TestPull_StartsFromACleanOutputDir(t *testing.T) {
	plain := []byte("not an archive")
	m, blobs := artifactOf(t, testLayer{title: "plain.txt", content: plain})
	ref := hostileRegistry(t, m, blobs) + "/test/reuse:v1"

	for name, stale := range map[string]string{
		"a stale blob":      "tmp/0-stale.txt",
		"a crane layout":    "tmp/blobs/sha256/abc",
		"earlier referrers": "referrers/application-spdx-json/abc/sbom.json",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := orasTestConfig(t, ref)
			cfg.AllowedTypes = []string{"helm"} // so plain.txt takes the copy path
			stalePath := filepath.Join(cfg.OutputDir, stale)
			if err := os.MkdirAll(filepath.Dir(stalePath), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stalePath, []byte("from another image"), 0644); err != nil {
				t.Fatal(err)
			}

			if _, err := Pull(context.Background(), cfg); err != nil {
				t.Fatalf("Pull: %v", err)
			}
			if _, err := Unpack(context.Background(), cfg); err != nil {
				t.Fatalf("Unpack: %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(cfg.OutputDir, "image"))
			if err != nil || len(entries) != 1 || entries[0].Name() != "plain.txt" {
				t.Errorf("image/ = %v (%v), want only plain.txt", entries, err)
			}
			if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
				t.Errorf("%s survived into this run", stale)
			}
		})
	}
}

func TestPull_SecondRunDropsEarlierReferrers(t *testing.T) {
	addr := startRegistry(t, "", registry.WithReferrersSupport(true))
	cfg, _ := orasTestConfig(t, pushOCIArtifact(t, addr, "test/with"))
	pushReferrer(t, cfg, "application/spdx+json", "sbom.json", []byte(testSBOM))

	run := func(wantReferrers int) {
		t.Helper()
		pulled, err := Pull(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := FetchReferrers(context.Background(), cfg, pulled.Digest); err != nil {
			t.Fatal(err)
		}
		dirs, _ := filepath.Glob(filepath.Join(cfg.OutputDir, "referrers", "*", "*"))
		if len(dirs) != wantReferrers {
			t.Errorf("referrers on disk = %v, want %d", dirs, wantReferrers)
		}
	}
	run(1)
	cfg.Image = pushOCIArtifact(t, startRegistry(t, "", registry.WithReferrersSupport(true)), "test/without")
	run(0)
}

// Blobs are created, never opened over something already there: if two names
// are one file to the file system in a way parseLayers does not know about
// (Unicode normalisation on APFS), the pull must fail rather than overwrite.
func TestFetchBlobToFile_RefusesToOverwrite(t *testing.T) {
	content := []byte("new")
	m, blobs := artifactOf(t, testLayer{content: content})
	cfg, tmpDir := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/excl:v1")
	repo, err := newOrasRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	layers, err := parseLayers(m)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tmpDir, "x")
	if err := os.WriteFile(dest, []byte("already here"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := fetchBlobToFile(context.Background(), repo, layers[0].Descriptor, dest, nil); err == nil {
		t.Error("expected an existing file to be refused")
	}
	if got, _ := os.ReadFile(dest); string(got) != "already here" {
		t.Errorf("existing file = %q, want it untouched", got)
	}
}

// Listing one blob twice is legal and must not trip the check above.
func TestPull_RepeatedLayerIsFetchedOnce(t *testing.T) {
	l := testLayer{content: tarGzBytes(t, "a.txt", digest.FromString("x").String())}
	m, blobs := artifactOf(t, l, l)
	cfg, tmpDir := orasTestConfig(t, hostileRegistry(t, m, blobs)+"/test/twice:v1")
	if _, err := pullWithOras(context.Background(), cfg, tmpDir); err != nil {
		t.Fatalf("a repeated layer should pull: %v", err)
	}
}

// A registry that never stops paging must hit the cap, not run until memory
// or the timeout gives out. Pages that repeat a digest or hold nothing add no
// referrer to count, so the pages themselves are capped too.
func TestFetchReferrers_EndlessPagingHitsTheCap(t *testing.T) {
	entry := func(seed string) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":2}`, ocispec.MediaTypeImageManifest, digest.FromString(seed))
	}
	for name, page := range map[string]func(int) string{
		"new digests":     func(n int) string { return entry(fmt.Sprint(n)) },
		"the same digest": func(int) string { return entry("same") },
		"empty pages":     func(int) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			var pages int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				pages++
				if pages > 50 {
					http.Error(w, "enough", http.StatusTeapot)
					return
				}
				w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
				w.Header().Set("Link", fmt.Sprintf(`<%s?page=%d>; rel="next"`, r.URL.Path, pages))
				fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, ocispec.MediaTypeImageIndex, page(pages))
			}))
			defer srv.Close()
			cfg, _ := orasTestConfig(t, srv.Listener.Addr().String()+"/test/paging:v1")
			cfg.MaxReferrers = 3
			_, err := FetchReferrers(context.Background(), cfg, digest.FromString("subject").String())
			if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "--max-referrers") {
				t.Errorf("error = %v after %d pages, want the --max-referrers limit", err, pages)
			}
			if pages > 5 {
				t.Errorf("fetched %d pages past a cap of 3 referrers", pages)
			}
		})
	}
}

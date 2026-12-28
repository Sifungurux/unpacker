package unpacker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// indexParts returns the raw manifest of the index at ref and, by
// architecture, of the images it lists.
func indexParts(t *testing.T, ref string) (index []byte, images map[string][]byte) {
	t.Helper()
	index, err := crane.Manifest(ref, crane.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	var m ocispec.Index
	if err := json.Unmarshal(index, &m); err != nil {
		t.Fatal(err)
	}
	images = map[string][]byte{}
	for _, d := range m.Manifests {
		raw, err := crane.Manifest(strings.TrimSuffix(ref, ":latest")+"@"+d.Digest.String(), crane.Insecure)
		if err != nil {
			t.Fatal(err)
		}
		images[d.Platform.Architecture] = raw
	}
	return index, images
}

func descriptorOf(mediaType string, raw []byte) ocispec.Descriptor {
	return ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
}

// verifyRun is what main does up to the unpack.
func verifyRun(t *testing.T, cfg *Config) (Pulled, *Verification, error) {
	t.Helper()
	pulled, err := Pull(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	result, err := FetchReferrers(context.Background(), cfg, pulled.Subjects()...)
	if err != nil {
		t.Fatalf("FetchReferrers: %v", err)
	}
	trust, err := ResolveTrust(context.Background(), cfg.Verify)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := Verify(context.Background(), cfg, trust, result, pulled.Subjects()...)
	return pulled, rec, err
}

// `cosign sign repo:tag` signs the index of a multi-platform image and nothing
// in it. That vouches for each image the index lists, and a signature on one of
// those only for that one.
func TestVerify_MultiPlatformImage(t *testing.T) {
	for _, tc := range []struct {
		name, signed string // "index" or an architecture
		pinned       bool   // pull the arm64 image by its own digest
		wantErr      bool
	}{
		{name: "index signed", signed: "index"},
		{name: "image signed", signed: "arm64"},
		{name: "another platform signed", signed: "amd64", wantErr: true},
		// Nothing then says that the image has anything to do with the index.
		{name: "index signed, image pinned", signed: "index", pinned: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startRegistry(t, "", registry.WithReferrersSupport(true))
			ref := pushOCIIndex(t, addr, "test/multi")
			index, images := indexParts(t, ref)

			raw, mediaType := index, ocispec.MediaTypeImageIndex
			if tc.signed != "index" {
				raw, mediaType = images[tc.signed], ocispec.MediaTypeImageManifest
			}
			signed := descriptorOf(mediaType, raw)
			if tc.pinned {
				ref = addr + "/test/multi@" + digest.FromBytes(images["arm64"]).String()
			}
			cfg, _ := orasTestConfig(t, ref)
			if !tc.pinned {
				cfg.Platform = "linux/arm64"
			}
			bundleJSON, keyPath := keySignBundle(t, raw)
			attachBundle(t, cfg, signed, bundleJSON)
			cfg.Verify = VerifyConfig{CosignKeyPath: keyPath}

			pulled, rec, err := verifyRun(t, cfg)
			if want := digest.FromBytes(images["arm64"]).String(); pulled.Digest != want {
				t.Errorf("digest = %s, want the image's own, %s", pulled.Digest, want)
			}
			if tc.wantErr {
				if !errors.Is(err, ErrVerification) || rec.Verified || rec.Subject != "" {
					t.Errorf("err = %v, record = %+v, want a refused signature", err, rec)
				}
				return
			}
			if err != nil || !rec.Verified {
				t.Fatalf("Verify: %v", err)
			}
			if rec.Subject != signed.Digest.String() {
				t.Errorf("subject = %s, want what was signed, %s", rec.Subject, signed.Digest)
			}
		})
	}
}

// A signature over something else does not count for being attached to the
// index.
func TestVerify_IndexSignatureMustCoverTheIndex(t *testing.T) {
	addr := startRegistry(t, "", registry.WithReferrersSupport(true))
	ref := pushOCIIndex(t, addr, "test/multi")
	index, _ := indexParts(t, ref)
	cfg, _ := orasTestConfig(t, ref)

	bundleJSON, keyPath := keySignBundle(t, []byte("some other index"))
	attachBundle(t, cfg, descriptorOf(ocispec.MediaTypeImageIndex, index), bundleJSON)
	cfg.Verify = VerifyConfig{CosignKeyPath: keyPath}
	if _, _, err := verifyRun(t, cfg); !errors.Is(err, ErrVerification) {
		t.Errorf("err = %v, want the signature refused", err)
	}
}

// The registry serves an index that is really signed, and another image for one
// of the digests in it.
func TestPull_ImageMustBeTheOneTheIndexLists(t *testing.T) {
	backend := registry.New()
	var image, substitute string // digests
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if image != "" && strings.HasSuffix(r.URL.Path, "/manifests/"+image) {
			// The type for which the header is believed: see manifestLimit.
			w.Header().Set("Content-Type", string(types.DockerManifestSchema1Signed))
			w.Header().Set("Docker-Content-Digest", image)
			r.URL.Path = strings.Replace(r.URL.Path, image, substitute, 1)
			rec := httptest.NewRecorder()
			backend.ServeHTTP(rec, r)
			w.Write(rec.Body.Bytes()) //nolint:errcheck // test server
			return
		}
		backend.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ref := pushOCIIndex(t, srv.Listener.Addr().String(), "test/multi")
	_, images := indexParts(t, ref)
	image = digest.FromBytes(images["amd64"]).String()
	substitute = digest.FromBytes(images["arm64"]).String()

	cfg, _ := orasTestConfig(t, ref)
	if pulled, err := Pull(context.Background(), cfg); err == nil {
		t.Errorf("pulled %+v, want another image's content refused", pulled)
	}
}

// The check behind the test above, without go-containerregistry's in front.
func TestCheckManifestDigest(t *testing.T) {
	raw, err := empty.Image.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkManifestDigest(empty.Image, digest.FromBytes(raw).String()); err != nil {
		t.Errorf("the right digest was refused: %v", err)
	}
	if err := checkManifestDigest(empty.Image, digest.FromString("another").String()); err == nil {
		t.Error("a manifest was accepted under another's digest")
	}
}

// An index inside an index is as before: the image has to be signed itself.
func TestPull_NestedIndexIsNotASubject(t *testing.T) {
	addr := startRegistry(t, "")
	inner, err := remote.Index(mustRef(t, pushOCIIndex(t, addr, "test/multi")))
	if err != nil {
		t.Fatal(err)
	}
	outer := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{
		Add: inner, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}})
	ref := addr + "/test/multi:nested"
	if err := remote.WriteIndex(mustRef(t, ref), outer); err != nil {
		t.Fatal(err)
	}
	cfg, _ := orasTestConfig(t, ref)
	pulled, err := Pull(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if pulled.IndexDigest != "" {
		t.Errorf("indexDigest = %s, but that index does not list the image", pulled.IndexDigest)
	}
}

func mustRef(t *testing.T, s string) name.Reference {
	t.Helper()
	ref, err := name.ParseReference(s, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// --max-referrers is for the image, however many digests it goes by.
func TestFetchReferrers_LimitCoversImageAndIndex(t *testing.T) {
	addr := startRegistry(t, "", registry.WithReferrersSupport(true))
	ref := pushOCIIndex(t, addr, "test/multi")
	index, images := indexParts(t, ref)
	cfg, _ := orasTestConfig(t, ref)
	onIndex := descriptorOf(ocispec.MediaTypeImageIndex, index)
	onImage := descriptorOf(ocispec.MediaTypeImageManifest, images["amd64"])
	pushReferrerManifest(t, cfg, &onIndex)
	pushReferrerManifest(t, cfg, &onImage)

	pulled, err := Pull(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxReferrers = 1
	if _, err := FetchReferrers(context.Background(), cfg, pulled.Subjects()...); !errors.Is(err, ErrLimit) {
		t.Errorf("err = %v, want a limit error for two referrers", err)
	}
	if err := os.RemoveAll(cfg.OutputDir + "/referrers"); err != nil {
		t.Fatal(err)
	}
	cfg.MaxReferrers = 2
	result, err := FetchReferrers(context.Background(), cfg, pulled.Subjects()...)
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, r := range result.Referrers {
		subjects = append(subjects, r.Subject)
	}
	if got, want := strings.Join(subjects, " "), onImage.Digest.String()+" "+onIndex.Digest.String(); got != want {
		t.Errorf("subjects = %s, want %s", got, want)
	}
}

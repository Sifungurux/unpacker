package unpacker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	orasremote "oras.land/oras-go/v2/registry/remote"
	orasauth "oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// Pulled says what a reference resolved to.
type Pulled struct {
	// Digest is the manifest that was pulled, as the registry served it. For
	// the crane path that is deliberately not the digest of the
	// media-type-normalised manifest written to the OCI layout, which no
	// registry knows about.
	Digest string
	// IndexDigest is the index the image was picked from, if there was one. It
	// is only set when that index lists Digest itself, so whoever signed the
	// index signed for this image too. `cosign sign` on a multi-platform tag
	// signs the index and nothing else.
	IndexDigest string
}

// Subjects are the digests that a referrer of this image can be attached to.
func (p Pulled) Subjects() []string {
	if p.IndexDigest == "" {
		return []string{p.Digest}
	}
	return []string{p.Digest, p.IndexDigest}
}

// Pull pulls the image to <outputDir>/tmp/ and writes <outputDir>/manifest.json.
// It tries oras-go first (OCI artifacts), then falls back to go-containerregistry (Docker images).
func Pull(ctx context.Context, cfg *Config) (Pulled, error) {
	tmpDir := filepath.Join(cfg.OutputDir, "tmp")
	// Whatever a previous run left would be filed under this run's digest:
	// the copy path takes every file in tmp/, and routing looks at what is
	// there. Cleared on the way in, not on the way out, so a failed run can
	// still be inspected. referrers/ goes here rather than in FetchReferrers
	// because a run that does not ask for referrers never gets that far.
	for _, stale := range []string{"tmp", "referrers", "manifest.json"} {
		if err := os.RemoveAll(filepath.Join(cfg.OutputDir, stale)); err != nil {
			return Pulled{}, fmt.Errorf("clear previous %s: %w", stale, err)
		}
	}
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		return Pulled{}, fmt.Errorf("create tmp dir: %w", err)
	}

	log.Printf("pulling %s with oras", cfg.Image)
	orasDigest, orasErr := pullWithOras(ctx, cfg, tmpDir)
	if orasErr == nil {
		log.Printf("resolved %s to %s", cfg.Image, orasDigest)
		return Pulled{Digest: orasDigest}, nil
	}
	// Out of time, a second attempt cannot succeed. Over a limit, it must not:
	// crane reads a manifest of up to 100 MiB before unpacker sees its size.
	if ctx.Err() != nil || errors.Is(orasErr, ErrLimit) {
		return Pulled{}, orasErr
	}

	log.Printf("oras failed (%v) — falling back to go-containerregistry", orasErr)
	if err := os.RemoveAll(tmpDir); err != nil {
		return Pulled{}, fmt.Errorf("clean partial oras output: %w", err)
	}
	pulled, craneErr := pullWithCrane(ctx, cfg)
	switch {
	case craneErr == nil:
		log.Printf("resolved %s to %s", cfg.Image, pulled.Digest)
		return pulled, nil
	case errors.Is(orasErr, errUseCraneFallback):
		// oras declined on purpose; it has nothing to say about the failure
		return Pulled{}, craneErr
	default:
		// crane's error describes its own attempt, which can hide why the
		// first one failed — e.g. a digest mismatch reported as a pull error.
		return Pulled{}, fmt.Errorf("oras: %w; crane fallback: %w", orasErr, craneErr)
	}
}

// newOrasRepository builds a repository client for cfg, shared by the pull and
// referrers paths so both authenticate and speak the same transport.
func newOrasRepository(cfg *Config) (*orasremote.Repository, error) {
	repo, err := orasremote.NewRepository(cfg.Image)
	if err != nil {
		return nil, fmt.Errorf("parse image reference: %w", err)
	}

	// oras takes everything before the first slash as a host; crane and docker
	// config files read "myorg/app" as Docker Hub. Going on would contact, and
	// offer Docker Hub credentials to, a host called "myorg". Refusing leaves
	// such a reference to crane.
	ref, err := name.ParseReference(cfg.Image)
	if err != nil {
		return nil, fmt.Errorf("parse image reference: %w", err)
	}
	if host := ref.Context().RegistryStr(); host != repo.Reference.Registry &&
		(host != name.DefaultRegistry || repo.Reference.Registry != "docker.io") {
		return nil, fmt.Errorf("%s does not name its registry: write it out, as in %s", cfg.Image, ref.Context().Name())
	}

	if cfg.Insecure {
		repo.PlainHTTP = true
	}

	auth, err := cfg.credentialsFor()
	if err != nil {
		return nil, err
	}
	if auth != nil {
		// Plain HTTP puts basic auth on the wire in the clear. Refusing by
		// default means a typo'd --insecure against a real registry cannot
		// leak a password; --insecure-allow-credentials is the way to say
		// "yes, this really is my own test registry".
		if repo.PlainHTTP && !cfg.AllowInsecureCredentials {
			return nil, fmt.Errorf("refusing to send credentials over plain HTTP to %s: "+
				"re-run with --insecure-allow-credentials if that is intended", repo.Reference.Registry)
		}
		// The credential is scoped to the registry oras parsed out of the
		// reference, not to a hand-split prefix of the image string: a bare
		// reference has no host in it at all, and docker.io resolves to a
		// different auth host than it is written as.
		repo.Client = &orasauth.Client{
			Client: retry.DefaultClient,
			Cache:  orasauth.NewCache(),
			Credential: orasauth.StaticCredential(repo.Reference.Registry, orasauth.Credential{
				Username:     auth.Username,
				Password:     auth.Password,
				RefreshToken: auth.IdentityToken,
				AccessToken:  auth.RegistryToken,
			}),
		}
	}
	return repo, nil
}

// downloadBudget bounds the download phase the way Limits bounds extraction.
// Without it --max-total-bytes only applies once the bytes are already in
// tmp/, so a registry declaring a 500 GB layer fills the disk before any limit
// is consulted — on a shared CI runner that is a denial of service against
// everything else on the box.
//
// This trusts desc.Size where extraction deliberately does not trust hdr.Size.
// The difference is which way the lie has to go: a registry that over-declares
// is rejected here, and one that under-declares still fails VerifyReader's
// size check while the bytes are in flight, which is where they actually stop.
type downloadBudget struct {
	maxFile     int64
	maxManifest int64
	remaining   int64
	totalFlag   string // the flag remaining came from, for the error
	entries     int    // files still allowed, counted by fetchLayers
	retained    int64  // registry-supplied text kept in memory for the whole run
}

func newDownloadBudget(lim Limits) *downloadBudget {
	lim = lim.withDefaults()
	return &downloadBudget{maxFile: lim.MaxFileBytes, maxManifest: lim.MaxManifestBytes,
		remaining: lim.MaxTotalBytes, totalFlag: "--max-total-bytes", entries: lim.MaxEntries}
}

// newImageBudget is the same for a container image. Ordinary ones are larger
// than an artifact may be, so --max-image-bytes is their only size limit here,
// as it is when they are unpacked.
func newImageBudget(lim Limits) *downloadBudget {
	lim = lim.withDefaults()
	return &downloadBudget{maxFile: math.MaxInt64, maxManifest: lim.MaxManifestBytes,
		remaining: lim.MaxImageBytes, totalFlag: "--max-image-bytes"}
}

// charge reserves desc.Size against the budget before a byte is fetched.
func (b *downloadBudget) charge(desc ocispec.Descriptor) error {
	if b == nil {
		return nil
	}
	if desc.Size < 0 {
		// Subtracting it below would widen the budget.
		return fmt.Errorf("blob %s declares a negative size", desc.Digest)
	}
	if desc.Size > b.maxFile {
		return limitErrorf("blob %s declares %d bytes, over the %d byte limit for a single file (--max-file-bytes)",
			desc.Digest, desc.Size, b.maxFile)
	}
	if desc.Size > b.remaining {
		return limitErrorf("blob %s declares %d bytes, past the %d byte total limit for this pull (%s)",
			desc.Digest, desc.Size, b.remaining, b.totalFlag)
	}
	b.remaining -= desc.Size
	return nil
}

// chargeMetadata is charge for a manifest or image config, which is held in
// memory and so gets a much tighter bound of its own.
func (b *downloadBudget) chargeMetadata(desc ocispec.Descriptor) error {
	if b != nil && desc.Size > b.maxManifest {
		return limitErrorf("manifest or config %s declares %d bytes, over the limit of %d (--max-manifest-bytes)",
			desc.Digest, desc.Size, b.maxManifest)
	}
	return b.charge(desc)
}

// retain charges text that outlives the document it came in. Documents are
// bounded one at a time; what is kept from each of them adds up.
func (b *downloadBudget) retain(texts ...string) error {
	if b == nil {
		return nil
	}
	for _, s := range texts {
		b.retained += int64(len(s))
	}
	if b.retained > b.maxManifest {
		return limitErrorf("referrers carry more than %d bytes of types and annotations (--max-manifest-bytes)", b.maxManifest)
	}
	return nil
}

// fetchBlobToFile writes the blob described by desc to destPath, hashing it in
// flight and refusing to leave a file behind unless it matches desc. budget
// bounds what may be written before it is; a nil budget is unbounded.
func fetchBlobToFile(ctx context.Context, fetcher content.Fetcher, desc ocispec.Descriptor, destPath string, budget *downloadBudget) error {
	if err := budget.charge(desc); err != nil {
		return err
	}

	rc, err := fetcher.Fetch(ctx, desc)
	if err != nil {
		return fmt.Errorf("fetch blob %s: %w", desc.Digest, err)
	}

	// O_EXCL: never follow or replace something already at that name.
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		rc.Close()
		return fmt.Errorf("create blob file: %w", err)
	}

	// VerifyReader hashes the blob as io.Copy drains it; Verify() then
	// compares that hash and the byte count against the descriptor. A
	// mismatch means the file on disk is not the blob that was named, so it
	// must not survive.
	vr := content.NewVerifyReader(rc, desc)
	_, copyErr := io.Copy(f, vr)
	if copyErr == nil {
		// must run before rc.Close(): Verify() peeks the body for
		// trailing bytes beyond the descriptor's declared size.
		copyErr = vr.Verify()
	}
	rc.Close()
	if closeErr := f.Close(); copyErr == nil {
		// a failed flush leaves a short file that hashed fine in flight
		copyErr = closeErr
	}
	if copyErr != nil {
		os.Remove(destPath) //nolint:errcheck // already returning an error
		return fmt.Errorf("blob %s (%s) failed verification against its declared digest: %w",
			filepath.Base(destPath), desc.Digest, copyErr)
	}
	return nil
}

// fetchLayers downloads layers into dir and returns the names written. A
// manifest may list the same blob twice; it is fetched once.
func fetchLayers(ctx context.Context, fetcher content.Fetcher, layers []layer, dir string, budget *downloadBudget) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for _, l := range layers {
		if seen[l.file] {
			continue
		}
		seen[l.file] = true
		// Small files are few bytes and still a block and an inode each.
		if budget != nil {
			if budget.entries--; budget.entries < 0 {
				return nil, limitErrorf("more files to download than --max-entries allows")
			}
		}
		if err := fetchBlobToFile(ctx, fetcher, l.Descriptor, filepath.Join(dir, l.file), budget); err != nil {
			return nil, err
		}
		names = append(names, l.file)
	}
	return names, nil
}

// errUseCraneFallback marks the expected "this isn't an OCI artifact" exit from
// pullWithOras, as opposed to a real failure worth reporting alongside crane's.
var errUseCraneFallback = errors.New("not an OCI artifact")

// craneFallbackReason reports why a manifest cannot be handled on the oras
// path, or "" when it can. The distinction is images versus artifacts, not
// OCI versus Docker -- getting that backwards is what caused both of the
// failures this function exists to prevent.
//
// It used to be a prefix test on "application/vnd.docker.", which let two
// shapes through that oras cannot actually handle:
//
//   - an OCI image INDEX. Not a docker media type, so it passed. The code
//     below then looked for a "layers" field, which an index does not have
//     (it has "manifests"), found none, downloaded no blobs and returned
//     SUCCESS. Every multi-platform image published as an OCI index --
//     measured at 47 of 95 references in one real fleet -- unpacked to an
//     empty directory while reporting that it had worked. Anything reading
//     that directory to decide whether an image is safe was reading
//     nothing.
//
//   - an OCI image MANIFEST. oras downloaded the layer blobs as bare files,
//     which is right for an artifact and wrong for an image: umoci needs an
//     oci-layout, and rejected the directory with "invalid image detected"
//     one step later.
//
// An index also needs crane for a second reason: choosing a platform. oras
// fetches the reference it was given, and for an index that is the list
// itself, not any image in it.
//
// A genuine OCI artifact -- a helm chart, a flux manifest -- keeps the oras
// path, which is the whole reason this tool uses oras at all. The test is
// the config media type, which is what the image-spec uses to say "this
// manifest describes a runnable image" as opposed to arbitrary content.
func craneFallbackReason(mediaType string, manifestBytes []byte) string {
	if strings.HasPrefix(mediaType, "application/vnd.docker.") {
		return fmt.Sprintf("docker manifest type %q", mediaType)
	}
	if mediaType == ocispec.MediaTypeImageIndex {
		return fmt.Sprintf("OCI image index %q needs a platform chosen", mediaType)
	}
	if mediaType == ocispec.MediaTypeImageManifest {
		var m struct {
			Config struct {
				MediaType string `json:"mediaType"`
			} `json:"config"`
		}
		// An unparseable manifest is not this function's error to report --
		// the caller parses it again and fails there with a better message.
		// Treating it as an artifact keeps that behaviour unchanged.
		if err := json.Unmarshal(manifestBytes, &m); err != nil {
			return ""
		}
		if m.Config.MediaType == ocispec.MediaTypeImageConfig {
			return fmt.Sprintf("OCI image manifest with config %q", m.Config.MediaType)
		}
	}
	return ""
}

// pullWithOras fetches the manifest and each layer blob directly from the registry.
//
// --insecure means two different things across the two paths, which is worth
// knowing before reading either: here it sets PlainHTTP (no TLS at all, via
// newOrasRepository), while pullWithCrane sets InsecureSkipVerify (TLS, but
// unverified). Both refuse to carry credentials without
// --insecure-allow-credentials.
func pullWithOras(ctx context.Context, cfg *Config, tmpDir string) (string, error) {
	repo, err := newOrasRepository(cfg)
	if err != nil {
		return "", err
	}

	// The reference was already parsed when the repository was built. Splitting
	// the string here instead used to turn repo@sha256:abc into the *tag* abc,
	// so digest-pinned pulls looked up a tag that does not exist. oras handles
	// repo:tag, repo@digest and repo:tag@digest (digest wins, per the spec).
	ref := repo.Reference.Reference
	if ref == "" {
		ref = "latest"
	}

	// fetch manifest
	desc, manifestReader, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("fetch manifest: %w", err)
	}
	// One budget for the whole pull: the total limit is shared across an
	// artifact's layers, the same way it is during extraction.
	budget := newDownloadBudget(cfg.Limits)
	if err := budget.chargeMetadata(desc); err != nil {
		manifestReader.Close()
		return "", err
	}
	// content.ReadAll hashes the body as it reads and rejects it unless the
	// bytes match desc.Digest and desc.Size. Without this the registry could
	// serve any manifest it liked for the requested tag.
	manifestBytes, err := content.ReadAll(manifestReader, desc)
	manifestReader.Close()
	if err != nil {
		return "", fmt.Errorf("read manifest %s: %w", desc.Digest, err)
	}

	// Anything that is a container IMAGE rather than an OCI artifact has to
	// go through crane, which writes the OCI layout umoci needs. Return an
	// error here so Pull() falls back to pullWithCrane.
	if reason := craneFallbackReason(desc.MediaType, manifestBytes); reason != "" {
		return "", fmt.Errorf("%s: %w", reason, errUseCraneFallback)
	}

	if cfg.Platform != "" {
		log.Printf("warning: %s is an artifact, not an image: --platform %s has no meaning for it", cfg.Image, cfg.Platform)
	}

	if err := os.WriteFile(filepath.Join(cfg.OutputDir, "manifest.json"), manifestBytes, 0644); err != nil {
		return "", fmt.Errorf("write manifest.json: %w", err)
	}

	layers, err := parseLayers(manifestBytes)
	if err != nil {
		return "", err
	}

	// The content type that ruled out an index above is only what the registry
	// said. An index has no layers, so a mislabelled one would unpack to an empty
	// image/ and count as success.
	if len(layers) == 0 {
		return "", fmt.Errorf("manifest %s, served as %q, lists no layers: nothing to unpack", desc.Digest, desc.MediaType)
	}

	// fetch each layer blob directly and write to tmpDir
	if _, err := fetchLayers(ctx, repo, layers, tmpDir, budget); err != nil {
		return "", err
	}

	// desc is the manifest descriptor: the digest referrers attach to
	return desc.Digest.String(), nil
}

// httpsOnly refuses plain HTTP. It wraps crane's transport whenever there are
// credentials to protect, because --insecure is not the only way there:
// go-containerregistry falls back to HTTP by itself for localhost and private
// addresses, and a redirect or token realm can name an http URL.
type httpsOnly struct{ next http.RoundTripper }

func (h httpsOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, fmt.Errorf("refusing to send credentials over plain HTTP to %s: "+
			"re-run with --insecure-allow-credentials if that is intended", r.URL.Host)
	}
	return h.next.RoundTrip(r)
}

// manifestLimit applies --max-manifest-bytes to crane, which reads manifests of
// up to 100 MiB into memory before unpacker sees any of them. It also drops the
// registry's own claim about what digest a manifest has.
type manifestLimit struct {
	next http.RoundTripper
	max  int64
}

func (m manifestLimit) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := m.next.RoundTrip(r)
	if err != nil || !isManifestRequest(r) {
		return resp, err
	}
	// go-containerregistry takes this header for the digest of a schema 1
	// manifest instead of hashing the body, and on an entry of an index it then
	// forgets that it was schema 1. The registry could answer for any digest
	// with any image. Without the header it always hashes.
	resp.Header.Del("Docker-Content-Digest")
	if resp.ContentLength > m.max {
		resp.Body.Close()
		return nil, m.exceeded()
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: m.max, exceeded: m.exceeded}
	return resp, nil
}

// isManifestRequest looks back through any redirects: the limit belongs to
// what was asked for, not to the URL the registry sent us on to.
func isManifestRequest(r *http.Request) bool {
	for r != nil {
		if strings.Contains(r.URL.Path, "/manifests/") {
			return true
		}
		if r.Response == nil {
			return false
		}
		r = r.Response.Request
	}
	return false
}

func (m manifestLimit) exceeded() error {
	return limitErrorf("registry sent a manifest over the limit of %d bytes (--max-manifest-bytes)", m.max)
}

// limitedBody fails once more than remaining bytes have been read, where
// io.LimitReader would report a clean end of file.
type limitedBody struct {
	io.ReadCloser
	remaining int64
	exceeded  func() error
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.remaining -= int64(n); b.remaining < 0 {
		return 0, b.exceeded()
	}
	return n, err
}

func pullWithCrane(ctx context.Context, cfg *Config) (Pulled, error) {
	tmpDir := filepath.Join(cfg.OutputDir, "tmp")

	opts := []crane.Option{crane.WithContext(ctx)}

	// Without this an image index resolves to crane's default, linux/amd64,
	// with nothing in the output saying a choice was made. A monitor running
	// on arm64 would silently review the wrong image.
	if cfg.Platform != "" {
		plat, err := v1.ParsePlatform(cfg.Platform)
		if err != nil {
			return Pulled{}, fmt.Errorf("parse --platform %q: %w", cfg.Platform, err)
		}
		opts = append(opts, crane.WithPlatform(plat))
	}

	auth, err := cfg.credentialsFor()
	if err != nil {
		return Pulled{}, err
	}
	transport := remote.DefaultTransport
	if cfg.Insecure {
		// Same guard as newOrasRepository, for the same reason: an
		// unverified certificate is a certificate an interceptor can
		// present, so basic auth over it is basic auth handed away. This
		// path carries more traffic than the oras one — every image index
		// and every Docker manifest routes here.
		if auth != nil && !cfg.AllowInsecureCredentials {
			return Pulled{}, fmt.Errorf("refusing to send credentials over unverified TLS to %s: "+
				"re-run with --insecure-allow-credentials if that is intended", cfg.Image)
		}
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // what --insecure asks for
		}
	}
	if auth != nil {
		if !cfg.AllowInsecureCredentials {
			transport = httpsOnly{transport}
		}
		opts = append(opts, crane.WithAuth(authn.FromConfig(*auth)))
	}
	opts = append(opts, crane.WithTransport(manifestLimit{transport, cfg.Limits.withDefaults().MaxManifestBytes}))

	// What crane.Pull does, in two steps. The index has to come out of this same
	// request: asked a second time, the registry could show a signed index for
	// an image that was picked from another one.
	desc, err := crane.Get(cfg.Image, opts...)
	if err != nil {
		return Pulled{}, fmt.Errorf("crane pull: %w", err)
	}
	img, err := desc.Image()
	if err != nil {
		return Pulled{}, fmt.Errorf("crane pull: %w", err)
	}
	// Taken before the OCI relabelling below, which changes the manifest bytes
	// and so its digest: referrers hang off the digest the registry serves.
	servedDigest, err := img.Digest()
	if err != nil {
		return Pulled{}, fmt.Errorf("resolve image digest: %w", err)
	}
	pulled := Pulled{Digest: servedDigest.String()}
	if err := checkManifestDigest(img, pulled.Digest); err != nil {
		return Pulled{}, err
	}
	if desc.MediaType.IsIndex() {
		if pulled.IndexDigest, err = listingIndex(desc, servedDigest); err != nil {
			return Pulled{}, err
		}
	}
	img = ociImage{img, ctx, &sync.Mutex{}}

	// crane.Pull is lazy — it has the manifest and none of the blobs, so the
	// declared sizes are known here and the bytes are not yet on disk.
	// AppendImage below is what writes them. This is the majority path (every
	// Docker manifest, every index, every image with an image config), so
	// leaving it unbounded would leave the limits covering the smaller half.
	manifest, err := img.Manifest()
	if err != nil {
		return Pulled{}, fmt.Errorf("read manifest: %w", err)
	}
	if n := len(manifest.Layers); n > maxLayers {
		return Pulled{}, tooManyLayers(n)
	}
	budget := newImageBudget(cfg.Limits)
	if err := budget.chargeMetadata(ocispec.Descriptor{
		Digest: digest.Digest(manifest.Config.Digest.String()),
		Size:   manifest.Config.Size,
	}); err != nil {
		return Pulled{}, err
	}
	if len(manifest.Layers) == 0 {
		return Pulled{}, fmt.Errorf("image %s lists no layers: nothing to unpack", servedDigest)
	}
	if cfg.Platform != "" {
		if err := checkPlatform(img, cfg.Platform); err != nil {
			return Pulled{}, err
		}
	}
	for _, desc := range manifest.Layers {
		if err := budget.charge(ocispec.Descriptor{
			Digest: digest.Digest(desc.Digest.String()),
			Size:   desc.Size,
		}); err != nil {
			return Pulled{}, err
		}
	}

	// write as OCI layout so umoci can unpack it.
	// tag annotation is required so umoci can resolve the image by name.
	p, err := layout.Write(tmpDir, empty.Index)
	if err != nil {
		return Pulled{}, fmt.Errorf("create OCI layout: %w", err)
	}
	if err := p.AppendImage(img, layout.WithAnnotations(map[string]string{
		"org.opencontainers.image.ref.name": "latest",
	})); err != nil {
		return Pulled{}, fmt.Errorf("append image to layout: %w", err)
	}

	// write manifest.json from the image manifest
	rawManifest, err := img.RawManifest()
	if err != nil {
		return Pulled{}, fmt.Errorf("get manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.OutputDir, "manifest.json"), rawManifest, 0644); err != nil {
		return Pulled{}, err
	}
	return pulled, nil
}

// checkManifestDigest hashes the manifest itself. go-containerregistry does so
// too, but has let a registry answer for a digest with other bytes before, and
// signatures are checked against nothing but this digest.
func checkManifestDigest(img v1.Image, served string) error {
	raw, err := img.RawManifest()
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	want, err := digest.Parse(served)
	if err != nil {
		return fmt.Errorf("parse manifest digest %q: %w", served, err)
	}
	if got := want.Algorithm().FromBytes(raw); got != want {
		return fmt.Errorf("manifest %s was served with content that hashes to %s", want, got)
	}
	return nil
}

// listingIndex returns the digest of the index in desc if it lists image, and
// "" if it does not: the image then came through an index inside this one. A
// signature on the outer index covers that too, but only by way of a manifest
// that is not at hand to check.
func listingIndex(desc *remote.Descriptor, image v1.Hash) (string, error) {
	var index struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(desc.Manifest, &index); err != nil {
		return "", fmt.Errorf("parse index %s: %w", desc.Digest, err)
	}
	for _, m := range index.Manifests {
		if m.Digest == image.String() {
			algorithm := digest.Digest(desc.Digest.String()).Algorithm()
			return algorithm.FromBytes(desc.Manifest).String(), nil
		}
	}
	return "", nil
}

// checkPlatform holds an image to --platform by what its own config says.
// crane applies the option only when it picks from an index, and the registry
// decides whether there is one.
func checkPlatform(img v1.Image, platform string) error {
	want, err := v1.ParsePlatform(platform)
	if err != nil {
		return fmt.Errorf("parse --platform %q: %w", platform, err)
	}
	config, err := img.ConfigFile()
	if err != nil {
		return fmt.Errorf("read image config: %w", err)
	}
	if config.OS == "" && config.Architecture == "" {
		log.Printf("warning: the image does not say which platform it is for: --platform %s could not be checked", platform)
		return nil
	}
	// Most configs leave the variant out even when the index entry has it.
	if config.OS != want.OS || config.Architecture != want.Architecture ||
		(want.Variant != "" && config.Variant != "" && config.Variant != want.Variant) {
		return fmt.Errorf("the registry returned an image for %s/%s, not for --platform %s", config.OS, config.Architecture, platform)
	}
	return nil
}

// ociImage wraps a v1.Image so its manifest always declares OCI media types
// for itself, its config, and its layers — regardless of what the source
// registry served. umoci (invoked by runUmoci in unpack.go) rejects any
// manifest/config/layer descriptor whose mediaType isn't the OCI one, and
// registries serving old Docker schema2 manifests (application/vnd.docker.*)
// fail that check even though the underlying blob bytes are byte-identical
// to their OCI counterparts. Relabeling here is therefore sufficient — no
// blob content is rewritten.
type ociImage struct {
	v1.Image
	ctx     context.Context
	parsing *sync.Mutex
}

// Layers replaces go-containerregistry's, whose layers each parse the whole
// manifest again, several times and all at once. A registry can make one that
// takes a hundred times its size in memory. Here the manifest is parsed once for
// all, and then only to start each download, one at a time and not after ctx is
// done.
func (o ociImage) Layers() ([]v1.Layer, error) {
	m, err := o.Manifest()
	if err != nil {
		return nil, err
	}
	layers := make([]v1.Layer, len(m.Layers))
	for i, desc := range m.Layers {
		if layers[i], err = partial.CompressedToLayer(ociLayer{o, desc}); err != nil {
			return nil, err
		}
	}
	return layers, nil
}

type ociLayer struct {
	image ociImage
	desc  v1.Descriptor
}

func (l ociLayer) Digest() (v1.Hash, error)            { return l.desc.Digest, nil }
func (l ociLayer) Size() (int64, error)                { return l.desc.Size, nil }
func (l ociLayer) MediaType() (types.MediaType, error) { return l.desc.MediaType, nil }

// Compressed only starts the download in turn. Reading it is not held up.
func (l ociLayer) Compressed() (io.ReadCloser, error) {
	l.image.parsing.Lock()
	defer l.image.parsing.Unlock()
	if err := l.image.ctx.Err(); err != nil {
		return nil, err
	}
	served, err := l.image.Image.LayerByDigest(l.desc.Digest)
	if err != nil {
		return nil, err
	}
	return served.Compressed()
}

func (o ociImage) MediaType() (types.MediaType, error) {
	return types.OCIManifestSchema1, nil
}

func (o ociImage) RawManifest() ([]byte, error) {
	b, err := o.Image.RawManifest()
	if err != nil {
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	m.MediaType = types.OCIManifestSchema1
	m.Config.MediaType = types.OCIConfigJSON
	for i := range m.Layers {
		m.Layers[i].MediaType = ociLayerMediaType(m.Layers[i].MediaType)
	}
	return json.Marshal(&m)
}

func (o ociImage) Manifest() (*v1.Manifest, error) { return partial.Manifest(o) }
func (o ociImage) Digest() (v1.Hash, error)        { return partial.Digest(o) }
func (o ociImage) Size() (int64, error)            { return partial.Size(o) }

// ociLayerMediaType maps a Docker layer media type to its OCI equivalent.
// Anything else (already OCI, or a type we don't recognize) passes through
// unchanged.
func ociLayerMediaType(mt types.MediaType) types.MediaType {
	switch mt {
	case types.DockerLayer:
		return types.OCILayer
	case types.DockerUncompressedLayer:
		return types.OCIUncompressedLayer
	case types.DockerForeignLayer:
		return types.OCIRestrictedLayer
	default:
		return mt
	}
}

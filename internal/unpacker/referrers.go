package unpacker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
)

// Result is written to <output-dir>/result.json by every run.
type Result struct {
	Image  string `json:"image"`
	Digest string `json:"digest"`
	// IndexDigest is the multi-platform index Digest was picked from.
	IndexDigest string     `json:"indexDigest,omitempty"`
	Referrers   []Referrer `json:"referrers"`
	// SkippedReferrers were listed by the registry but not downloaded.
	SkippedReferrers []SkippedReferrer `json:"skippedReferrers,omitempty"`
	// Omitted says what the artifact held that is not in image/: links and
	// devices, and layers that --mediatype left out. A successful run can still
	// be an incomplete copy, and the log is not where a consumer looks.
	Omitted []string `json:"omitted,omitempty"`
	// Verification is nil when no verify flag was passed. That has to stay
	// distinguishable from a failed verification: absent means nobody asked.
	Verification *Verification `json:"verification,omitempty"`
	// Error is absent on success. Without it a failed run left the previous
	// run's result.json in place, so a consumer reading the file rather than
	// the exit code saw stale success -- the same silent misread that atomic
	// image/ publication fixed for the directory.
	Error *ResultError `json:"error,omitempty"`
}

// ResultError names which stage failed, so a consumer can tell a registry
// problem from a refused signature without parsing the message.
type ResultError struct {
	Stage   string `json:"stage"` // "config", "pull", "referrers", "verify", "unpack", "result" or "incomplete"
	Message string `json:"message"`
}

// Referrer is one artifact attached to the pulled image — an SBOM, an in-toto
// attestation, a cosign signature — as downloaded to disk.
type Referrer struct {
	ArtifactType string            `json:"artifactType"`
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Subject      string            `json:"subject"` // what it is attached to: the image or its index
	Size         int64             `json:"size"`
	Path         string            `json:"path"`  // relative to the output dir
	Files        []string          `json:"files"` // written inside Path
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// SkippedReferrer is one the registry listed under the image, but which does
// not itself say what it is attached to.
type SkippedReferrer struct {
	ArtifactType string `json:"artifactType"`
	Digest       string `json:"digest"`
	Subject      string `json:"subject"` // what the registry listed it under
	Reason       string `json:"reason"`
}

// FetchReferrers queries the OCI 1.1 referrers API for each of the subjects and
// downloads every attached artifact to <output-dir>/referrers/<type>/<digest>/.
// The limits are for all subjects together.
// On failure the result still lists what was written before it.
//
// Registries that predate OCI 1.1 are a no-op, not a failure: oras falls back
// to the referrers tag schema, and when that is absent too the answer is simply
// an empty list. Only a transport or verification failure is an error.
func FetchReferrers(ctx context.Context, cfg *Config, subjects ...string) (*Result, error) {
	result := &Result{Image: cfg.Image, Referrers: []Referrer{}}
	if len(subjects) > 0 {
		result.Digest = subjects[0]
	}

	repo, err := newOrasRepository(cfg)
	if err != nil {
		return nil, err
	}

	// One page per allowed referrer is already generous. This catches a registry
	// that pages forever without adding anything new to count.
	repo.ReferrerListMaxPages = cfg.maxReferrers()

	// Shared with the pull phase in spirit but not in state: referrers are a
	// separate download, so they get their own budget rather than eating the
	// artifact's.
	budget := newDownloadBudget(cfg.Limits)

	type listed struct {
		ocispec.Descriptor
		subject digest.Digest
	}
	var descs []listed
	seen := map[digest.Digest]bool{} // pages may overlap; one directory per digest
	for _, s := range subjects {
		subject, err := digest.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("parse subject digest %q: %w", s, err)
		}
		before := len(descs)
		err = repo.Referrers(ctx, ocispec.Descriptor{Digest: subject}, "", func(refs []ocispec.Descriptor) error {
			for _, d := range refs {
				if !seen[d.Digest] {
					seen[d.Digest] = true
					if err := budget.retain(d.MediaType, d.ArtifactType); err != nil {
						return err
					}
					// Nothing else is taken from the listing. No digest covers it,
					// so annotations come from the referrer's own manifest.
					descs = append(descs, listed{ocispec.Descriptor{
						MediaType: d.MediaType, ArtifactType: d.ArtifactType, Digest: d.Digest, Size: d.Size}, subject})
				}
			}
			// Checked per page: a registry that never stops paging would
			// otherwise never reach the check.
			if max := cfg.maxReferrers(); len(descs) > max {
				return limitErrorf("registry listed %d referrers for %s, over the limit of %d (--max-referrers)",
					len(descs), strings.Join(subjects, " and "), max)
			}
			return nil
		})
		switch {
		case errors.Is(err, errdef.ErrUnsupported):
			log.Printf("registry does not support the referrers API — no referrers fetched for %s", subject)
		case errors.Is(err, errdef.ErrTooManyPages):
			return nil, limitErrorf("referrers listing for %s never ended: %v (--max-referrers)", subject, err)
		case err != nil:
			return nil, fmt.Errorf("query referrers for %s: %w", subject, err)
		case len(descs) == before:
			log.Printf("no referrers found for %s (the registry may not implement the referrers API)", subject)
		}
	}

	baseDir := filepath.Join(cfg.OutputDir, "referrers")
	for _, desc := range descs {
		ref, err := downloadReferrer(ctx, repo, desc.Descriptor, baseDir, desc.subject, budget)
		if err != nil {
			// What did land goes back with the error, for the record.
			return result, err
		}
		if ref.Digest == "" {
			result.SkippedReferrers = append(result.SkippedReferrers, SkippedReferrer{
				ArtifactType: ref.ArtifactType, Digest: desc.Digest.String(),
				Subject: desc.subject.String(), Reason: "no subject"})
			continue
		}
		log.Printf("referrer %s (%s) -> %s", desc.Digest, ref.ArtifactType, ref.Path)
		result.Referrers = append(result.Referrers, ref)
	}

	return result, nil
}

// downloadReferrer writes one referrer's manifest and its layer blobs under
// baseDir, returning what was written.
// A Referrer with no digest and a nil error means it was skipped for having no
// subject, not that nothing went wrong.
func downloadReferrer(ctx context.Context, repo content.Fetcher, desc ocispec.Descriptor, baseDir string, subject digest.Digest, budget *downloadBudget) (Referrer, error) {
	// Digests name directories and files below, and Encoded() panics on a
	// malformed one: see parseLayers.
	if err := desc.Digest.Validate(); err != nil {
		return Referrer{}, fmt.Errorf("referrer has an invalid digest %q: %w", desc.Digest, err)
	}
	if err := budget.chargeMetadata(desc); err != nil {
		return Referrer{}, fmt.Errorf("referrer %s: %w", desc.Digest, err)
	}

	// FetchAll verifies the bytes against desc before returning them
	manifestBytes, err := content.FetchAll(ctx, repo, desc)
	if err != nil {
		return Referrer{}, fmt.Errorf("fetch referrer manifest %s: %w", desc.Digest, err)
	}

	var m struct {
		ArtifactType string              `json:"artifactType"`
		Config       ocispec.Descriptor  `json:"config"`
		Subject      *ocispec.Descriptor `json:"subject"`
		Annotations  map[string]string   `json:"annotations"`
	}
	parseErr := json.Unmarshal(manifestBytes, &m)

	// The manifest is the authoritative source for the artifact type. Some
	// registries fill the referrers index entry from config.mediaType instead
	// (the pre-artifactType convention), which would file an SBOM under the
	// empty-config type and vary the layout by registry.
	artifactType := firstNonEmpty(m.ArtifactType, desc.ArtifactType, m.Config.MediaType, desc.MediaType)

	// Digest verification proves the registry served the bytes it advertised.
	// It does not prove the artifact claims to be about *this* image. On the
	// referrers-tag-schema fallback the listing is an ordinary tag whose
	// contents the registry controls outright, so without this check a
	// compromised registry can file a genuine, correctly-signed SBOM
	// belonging to some other benign image under this digest.
	switch {
	case m.Subject != nil && m.Subject.Digest != subject:
		return Referrer{}, fmt.Errorf("referrer %s claims subject %s, not %s: refusing to file it under this image",
			desc.Digest, m.Subject.Digest, subject)
	case m.Subject == nil:
		// Per OCI 1.1 a referrer is defined by having a subject, so this
		// should not happen — but rejecting the run would break
		// --with-referrers against any registry whose fallback listing omits
		// it. Skipping keeps unverifiable content off disk without turning a
		// working pull into a failure.
		// ponytail: skip-and-warn for compatibility; make it a hard error
		// once no real registry is seen doing this.
		log.Printf("referrer %s declares no subject — skipped, as nothing ties it to %s", desc.Digest, subject)
		return Referrer{ArtifactType: artifactType}, budget.retain(artifactType)
	}

	if err := budget.retain(artifactType); err != nil {
		return Referrer{}, err
	}
	for k, v := range m.Annotations {
		if err := budget.retain(k, v); err != nil {
			return Referrer{}, err
		}
	}

	relPath := filepath.Join("referrers", typeDirName(artifactType), desc.Digest.Encoded())
	dir := filepath.Join(baseDir, typeDirName(artifactType), desc.Digest.Encoded())
	if err := os.MkdirAll(dir, 0755); err != nil {
		return Referrer{}, fmt.Errorf("create referrer dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifestBytes, 0644); err != nil {
		return Referrer{}, fmt.Errorf("write referrer manifest: %w", err)
	}

	ref := Referrer{
		ArtifactType: artifactType,
		MediaType:    desc.MediaType,
		Digest:       desc.Digest.String(),
		Subject:      subject.String(),
		Size:         desc.Size,
		Path:         relPath,
		Files:        []string{"manifest.json"},
		Annotations:  m.Annotations,
	}

	if parseErr != nil {
		// An index or an unparseable body still has its manifest on disk; the
		// payload just isn't a layer list we can walk.
		log.Printf("referrer %s: manifest is not a layer list (%v) — kept manifest.json only", desc.Digest, parseErr)
		return ref, nil
	}

	layers, err := parseLayers(manifestBytes, "manifest.json")
	if err != nil {
		return Referrer{}, fmt.Errorf("referrer %s: %w", desc.Digest, err)
	}
	names, err := fetchLayers(ctx, repo, layers, dir, budget)
	if err != nil {
		return Referrer{}, fmt.Errorf("referrer %s: %w", desc.Digest, err)
	}
	ref.Files = append(ref.Files, names...)
	return ref, nil
}

// WriteResult writes result.json to the output dir, creating it if needed. It
// is written on every run, not only with --with-referrers, so the resolved
// digest is always recorded for whatever consumes the output. The file is
// replaced by rename, so a reader never sees half of one.
func WriteResult(cfg *Config, result *Result) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("encode result.json: %w", err)
	}
	if err := os.MkdirAll(cfg.OutputDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	path := filepath.Join(cfg.OutputDir, "result.json")
	if err := os.WriteFile(path+".tmp", append(data, '\n'), 0644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// typeDirName turns an artifact type into one directory name. The value comes
// from the registry, so it is not allowed to contribute a path separator, a
// parent reference, or an unbounded name.
func typeDirName(artifactType string) string {
	var b strings.Builder
	for _, r := range artifactType {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	name := strings.Trim(b.String(), "-.")
	if name == "" {
		return "unknown"
	}
	if len(name) > 100 {
		name = name[:100]
	}
	return name
}

// safeFileName reduces a registry-supplied title annotation to a bare file
// name, falling back when it does not survive that.
func safeFileName(name, fallback string) string {
	base := filepath.Base(filepath.Clean("/" + name))
	if base == "." || base == ".." || base == string(filepath.Separator) || base == "" {
		return fallback
	}
	return base
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

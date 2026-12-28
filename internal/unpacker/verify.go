package unpacker

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	digest "github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
)

// CosignBundleArtifactType is what `cosign sign --registry-referrers-mode
// oci-1-1` attaches. Discovery is deliberately limited to the referrers API:
// cosign's legacy sha256-<hex>.sig tag scheme is not consulted, so a signature
// pushed that way reads as absent — a refused pull rather than a false pass.
const CosignBundleArtifactType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// cosignSignPredicateType is what cosign v3 puts in the statement it signs for
// an image, as opposed to an attestation about one.
const cosignSignPredicateType = "https://sigstore.dev/cosign/sign/v1"

// VerifyConfig is the verification half of Config. The zero value means no
// verification was requested, which must stay distinguishable from "verified"
// all the way out to result.json.
type VerifyConfig struct {
	CosignIdentity   string
	CosignOIDCIssuer string
	CosignKeyPath    string
	TrustedRootPath  string
	TUFMirror        string
	TUFRootPath      string
}

// Requested reports whether the user asked for verification at all.
func (v VerifyConfig) Requested() bool {
	return v.CosignIdentity != "" || v.CosignKeyPath != ""
}

func (v VerifyConfig) usesTrustRoot() bool {
	return v.TrustedRootPath != "" || v.TUFMirror != "" || v.TUFRootPath != ""
}

// Validate rejects flag combinations rather than silently picking one. A trust
// flag that is accepted and then ignored is the failure mode this whole change
// exists to avoid.
func (v VerifyConfig) Validate() error {
	switch {
	case v.CosignIdentity != "" && v.CosignKeyPath != "":
		return errors.New("--verify-cosign-identity and --verify-cosign-key are different verification modes: pass one")
	case v.CosignIdentity != "" && v.CosignOIDCIssuer == "":
		return errors.New("--verify-cosign-identity needs --verify-cosign-oidc-issuer: an identity regex unanchored to an issuer matches across issuers")
	case v.CosignOIDCIssuer != "" && v.CosignIdentity == "":
		return errors.New("--verify-cosign-oidc-issuer needs --verify-cosign-identity")
	case v.CosignKeyPath != "" && v.usesTrustRoot():
		return errors.New("--verify-cosign-key verifies against the key alone and never consults a trusted root: drop the --verify-trusted-root/--verify-tuf-* flag")
	case v.TUFRootPath != "" && v.TUFMirror == "":
		return errors.New("--verify-tuf-root needs --verify-tuf-mirror")
	case v.usesTrustRoot() && !v.Requested():
		return errors.New("a --verify-trusted-root/--verify-tuf-* flag says what to trust but not what to check: " +
			"add --verify-cosign-identity or --verify-cosign-key, or drop it")
	case v.TrustedRootPath != "" && v.TUFMirror != "":
		return errors.New("--verify-trusted-root and --verify-tuf-mirror are two ways to get the same material: pass one")
	}
	return nil
}

// Verification records what was checked against what. It is written to
// result.json so a consumer can tell "verified" from "nobody asked" without
// reading the exit code.
type Verification struct {
	Mode            string   `json:"mode"` // "keyless" or "key"
	Identity        string   `json:"identity,omitempty"`
	OIDCIssuer      string   `json:"oidcIssuer,omitempty"`
	KeyPath         string   `json:"keyPath,omitempty"`
	TrustSource     string   `json:"trustSource"`       // "public", "trusted-root", "tuf"
	TimestampSource string   `json:"timestampSource"`   // see observerOptions
	Bundles         []string `json:"bundles"`           // digests of the bundles checked
	Subject         string   `json:"subject,omitempty"` // the digest the accepted signature covers
	Verified        bool     `json:"verified"`
	Error           string   `json:"error,omitempty"`
}

// Record is the verification result before anything has been checked, or nil
// when nobody asked. Every outcome starts from it, so a run that fails early
// still says that verification was requested and did not happen.
func (v VerifyConfig) Record() *Verification {
	if !v.Requested() {
		return nil
	}
	rec := &Verification{
		Mode:       "keyless",
		Identity:   v.CosignIdentity,
		OIDCIssuer: v.CosignOIDCIssuer,
		KeyPath:    v.CosignKeyPath,
		Bundles:    []string{},
	}
	if v.CosignKeyPath != "" {
		rec.Mode = "key"
	}
	return rec
}

// trustedMaterial resolves what unpacker will trust, and names the source for
// result.json. Precedence: an explicit file, then a TUF repository, then the
// public good instance.
func trustedMaterial(v VerifyConfig) (root.TrustedMaterial, string, error) {
	switch {
	case v.CosignKeyPath != "":
		material, err := publicKeyMaterial(v.CosignKeyPath)
		return material, "key", err

	case v.TrustedRootPath != "":
		tr, err := root.NewTrustedRootFromPath(v.TrustedRootPath)
		if err != nil {
			return nil, "", fmt.Errorf("read trusted root %s: %w", v.TrustedRootPath, err)
		}
		return tr, "trusted-root", nil

	case v.TUFMirror != "":
		opts := tuf.DefaultOptions()
		opts.RepositoryBaseURL = v.TUFMirror
		if v.TUFRootPath != "" {
			rootJSON, err := os.ReadFile(v.TUFRootPath)
			if err != nil {
				return nil, "", fmt.Errorf("read TUF root %s: %w", v.TUFRootPath, err)
			}
			opts.Root = rootJSON
		}
		tr, err := root.FetchTrustedRootWithOptions(opts)
		if err != nil {
			return nil, "", fmt.Errorf("fetch trusted root from %s: %w", v.TUFMirror, err)
		}
		return tr, "tuf", nil

	default:
		tr, err := root.FetchTrustedRoot()
		if err != nil {
			return nil, "", fmt.Errorf("fetch the public Sigstore trusted root: %w", err)
		}
		return tr, "public", nil
	}
}

// trustedMaterialWithin is trustedMaterial bounded by ctx. The TUF client takes
// no context, so its fetch is abandoned rather than cancelled; the process is
// about to exit in that case.
func trustedMaterialWithin(ctx context.Context, v VerifyConfig) (root.TrustedMaterial, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", fmt.Errorf("resolve trust material: %w", err)
	}
	type resolved struct {
		tm     root.TrustedMaterial
		source string
		err    error
	}
	done := make(chan resolved, 1)
	go func() {
		tm, source, err := trustedMaterial(v)
		done <- resolved{tm, source, err}
	}()
	select {
	case r := <-done:
		return r.tm, r.source, r.err
	case <-ctx.Done():
		return nil, "", fmt.Errorf("resolve trust material: %w", ctx.Err())
	}
}

// publicKeyMaterial builds trust from a bare cosign public key. There is no
// certificate chain and no trusted root involved, which is why combining
// --verify-cosign-key with a trust-root flag is rejected outright.
func publicKeyMaterial(path string) (root.TrustedMaterial, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cosign key %s: %w", path, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("cosign key %s is not PEM", path)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cosign key %s: %w", path, err)
	}
	verifier, err := signature.LoadVerifier(pub, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("load cosign key %s: %w", path, err)
	}
	// A bare key carries no validity window of its own, so it is trusted for
	// all time. The signature's own timestamp is what bounds it.
	key := root.NewExpiringKey(verifier, time.Time{}, time.Time{})
	return root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
		return key, nil
	}), nil
}

// observerOptions decides where a signature's *time* comes from, which cannot
// be left implicit: NewVerifier refuses to construct without at
// least one source.
//
// Rekor v2 is the case that shapes this. sigstore-go takes an integrated
// timestamp only from an inclusion promise (pkg/verify/tlog.go), and Rekor v2
// issues an inclusion proof against a checkpoint instead — so a Rekor-v2-only
// cluster with no timestamp authority yields no observer timestamp at all.
// Log *inclusion* is still fully verified there; only the attestation of when
// is missing, so the run proceeds with the current time and result.json says
// so rather than a flag default hiding it.
func observerOptions(tm root.TrustedMaterial) ([]verify.VerifierOption, string, error) {
	// A bare cosign key has no log and no timestamp authority by
	// construction, so the fail-closed rule below -- which is about a cluster
	// that attests nothing -- would wrongly reject every key-based run.
	if _, isBareKey := tm.(*root.TrustedPublicKeyMaterial); isBareKey {
		return []verify.VerifierOption{verify.WithCurrentTime()}, "none-bare-key", nil
	}

	var (
		opts     []verify.VerifierOption
		hasRekor bool
		hasTSA   bool
	)
	if tr, ok := tm.(interface {
		RekorLogs() map[string]*root.TransparencyLog
	}); ok {
		hasRekor = len(tr.RekorLogs()) > 0
	}
	if tr, ok := tm.(interface {
		TimestampingAuthorities() []root.TimestampingAuthority
	}); ok {
		hasTSA = len(tr.TimestampingAuthorities()) > 0
	}

	if hasRekor {
		// Inclusion is required whenever the cluster runs a log, on both
		// Rekor versions.
		opts = append(opts, verify.WithTransparencyLog(1))
	}

	switch {
	case hasTSA:
		return append(opts, verify.WithSignedTimestamps(1)), "tsa", nil
	case hasRekor:
		// Rekor v1 signs the time it logged a signature. Rekor v2 does not,
		// which is what clockVerifier is for.
		return append(opts, verify.WithIntegratedTimestamps(1)), "rekor", nil
	default:
		return nil, "", errors.New("the trusted root has no Rekor log and no timestamp authority, " +
			"so nothing attests to this signature: verification cannot be meaningful against it")
	}
}

// Verify checks the signatures attached to the subjects, and is a precondition
// of unpacking rather than a step after it. A signature over any one of them is
// enough, so each has to vouch for the image by itself: see Pulled.
//
// The bundles are those FetchReferrers already wrote to disk. Every one of them
// has been digest-verified against its descriptor and checked to name the
// subject it is filed under before it gets here.
func Verify(ctx context.Context, cfg *Config, trust *Trust, result *Result, subjects ...string) (*Verification, error) {
	rec := cfg.Verify.Record()
	err := verifyBundles(ctx, cfg, trust, result, subjects, rec)
	if err != nil {
		rec.Error = err.Error()
	}
	return rec, err
}

func verifyBundles(ctx context.Context, cfg *Config, trust *Trust, result *Result, subjects []string, rec *Verification) error {
	rec.TrustSource = trust.source
	verifiers := map[string]*signatureVerifier{}
	for _, s := range subjects {
		subject, err := digest.Parse(s)
		if err != nil {
			return fmt.Errorf("parse resolved digest %q: %w", s, err)
		}
		if verifiers[s], err = newSignatureVerifier(trust, subject); err != nil {
			return err
		}
	}
	timestampSource := trust.timestampSource

	bundles := attachedBundles(cfg, result, verifiers)
	if len(bundles) == 0 {
		return fmt.Errorf("%w: no %s referrer attached to %s: nothing to verify "+
			"(cosign's default tag scheme is not consulted — sign with COSIGN_EXPERIMENTAL=1 and --registry-referrers-mode oci-1-1)",
			ErrVerification, CosignBundleArtifactType, strings.Join(subjects, " or to its index "))
	}

	var lastErr error
	maxBundle := cfg.Limits.withDefaults().MaxManifestBytes
	for _, attached := range bundles {
		path, sv := attached.path, verifiers[attached.subject]
		if err := ctx.Err(); err != nil {
			return err
		}
		// Nothing about a bundle is verified until it has been parsed, and that
		// takes about 50 times its size in memory. Skipped rather than fatal: a
		// large SBOM attestation may well sit beside the signature.
		if fi, err := os.Stat(path); err == nil && fi.Size() > maxBundle {
			lastErr = limitErrorf("bundle %s is %d bytes, over the limit of %d (--max-manifest-bytes)",
				filepath.Base(path), fi.Size(), maxBundle)
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read signature bundle %s: %w", path, err)
		}
		var b bundle.Bundle
		if err := b.UnmarshalJSON(raw); err != nil {
			lastErr = fmt.Errorf("parse signature bundle %s: %w", filepath.Base(path), err)
			continue
		}
		rec.Bundles = append(rec.Bundles, digest.FromBytes(raw).String())

		res, err := sv.verifyEntity(&b)
		if err != nil {
			lastErr = fmt.Errorf("bundle %s: %w", filepath.Base(path), err)
			continue
		}
		// Recorded from what was actually observed rather than predicted from
		// the trusted root: with Rekor v2 and no TSA there is no observed
		// timestamp at all, and result.json should say that plainly instead of
		// implying the log vouched for the time.
		rec.TimestampSource = observedTimestamp(res, timestampSource)

		// One good signature is enough: the policy already pins the artifact
		// digest and the identity, so anything that satisfies it is a
		// signature by someone trusted over this exact image.
		rec.Verified = true
		rec.Subject = attached.subject
		log.Printf("verified %s against %s (%s trust, %s timestamp)", attached.subject, filepath.Base(path), sv.source, rec.TimestampSource)
		return nil
	}

	if rec.TimestampSource == "" {
		rec.TimestampSource = timestampSource
	}
	if lastErr == nil {
		lastErr = errors.New("no signature satisfied the policy")
	}
	return fmt.Errorf("%w: %w", ErrVerification, lastErr)
}

// Trust is everything about a verification that can be settled before the
// artifact is known: the trust material, where the time comes from, and the
// identity or key policy.
type Trust struct {
	verifier        *verify.Verifier
	clockVerifier   *verify.Verifier // second attempt, or nil: see verifyEntity
	policyOpts      []verify.PolicyOption
	source          string
	timestampSource string
}

// ResolveTrust loads trust material and builds the policy, so that a missing
// key, a malformed trusted root or an unreachable TUF mirror is reported
// before anything is downloaded.
func ResolveTrust(ctx context.Context, v VerifyConfig) (*Trust, error) {
	policyOpts, err := policyOptions(v)
	if err != nil {
		return nil, err
	}
	tm, source, err := trustedMaterialWithin(ctx, v)
	if err != nil {
		return nil, err
	}
	verifierOpts, timestampSource, err := observerOptions(tm)
	if err != nil {
		return nil, err
	}
	verifier, err := verify.NewVerifier(tm, verifierOpts...)
	if err != nil {
		return nil, fmt.Errorf("build verifier: %w", err)
	}
	trust := &Trust{verifier: verifier, policyOpts: policyOpts, source: source, timestampSource: timestampSource}
	if timestampSource == "rekor" {
		trust.clockVerifier, err = verify.NewVerifier(tm, verify.WithTransparencyLog(1), verify.WithCurrentTime())
		if err != nil {
			return nil, fmt.Errorf("build verifier: %w", err)
		}
	}
	return trust, nil
}

// signatureVerifier is a Trust bound to one digest. Applying it to a bundle is
// separate from reading one off disk, which is what lets the policy be tested
// against a signed entity directly, without a JSON round-trip in the way.
type signatureVerifier struct {
	*Trust
	policy verify.PolicyBuilder
}

func newSignatureVerifier(trust *Trust, subject digest.Digest) (*signatureVerifier, error) {
	// Bound to the digest Pull resolved, never the tag, so a tag repointed
	// between resolve and verify cannot pass.
	digestBytes, err := hexDigestBytes(subject)
	if err != nil {
		return nil, err
	}

	return &signatureVerifier{
		Trust:  trust,
		policy: verify.NewPolicy(verify.WithArtifactDigest(subject.Algorithm().String(), digestBytes), trust.policyOpts...),
	}, nil
}

func (s *signatureVerifier) verifyEntity(se verify.SignedEntity) (*verify.VerificationResult, error) {
	res, err := s.verifier.Verify(se, s.policy)
	if err != nil && s.clockVerifier != nil {
		// A Rekor v2 entry carries no time, so its certificate can only be
		// checked against the clock. These have to be two attempts: given both
		// times at once, sigstore-go wants the certificate valid at each, and
		// that refuses every signature older than its certificate.
		var clockErr error
		if res, clockErr = s.clockVerifier.Verify(se, s.policy); clockErr != nil {
			// Both, because either one alone can hide the reason: the first
			// is only "no timestamp" for v2, the second only "expired" for v1.
			err = fmt.Errorf("by the log's time: %w; by the current time: %w", err, clockErr)
		} else {
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	// Attestations are the same type of bundle, by the same identity, over the
	// same digest. They say something about an image, which may well be that it
	// failed a scan; only this predicate says "I signed it". cosign verify
	// draws the same line. Without a statement it is a plain signature.
	if res.Statement != nil && res.Statement.PredicateType != cosignSignPredicateType {
		return nil, fmt.Errorf("it is an attestation of type %q, not a signature", res.Statement.PredicateType)
	}
	return res, nil
}

// observedTimestamp names where the verified time actually came from. An empty
// set means the signature was accepted on inclusion and certificate validity
// alone -- the Rekor v2 case, where the log issues no inclusion promise.
func observedTimestamp(res *verify.VerificationResult, planned string) string {
	if res == nil || len(res.VerifiedTimestamps) == 0 {
		if planned == "rekor" {
			return "none-rekor-v2"
		}
		return "none"
	}
	types := make([]string, 0, len(res.VerifiedTimestamps))
	for _, ts := range res.VerifiedTimestamps {
		// "CurrentTime" is what sigstore-go reports when it was told to fall
		// back to the clock, which is the absence of an observer rather than
		// one more kind of observer. Reporting it as a source would be the
		// exact overstatement result.json exists to avoid.
		if ts.Type == "CurrentTime" {
			continue
		}
		types = append(types, ts.Type)
	}
	if len(types) == 0 {
		if planned == "rekor" {
			return "none-rekor-v2"
		}
		return planned
	}
	sort.Strings(types)
	return strings.Join(slicesCompact(types), "+")
}

// slicesCompact drops adjacent duplicates: two Rekor entries are one source.
func slicesCompact(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func policyOptions(v VerifyConfig) ([]verify.PolicyOption, error) {
	if v.CosignKeyPath != "" {
		return []verify.PolicyOption{verify.WithKey()}, nil
	}
	// The issuer is matched exactly. The identity is a regex and is not anchored
	// for the caller: "myorg" matches anywhere, so the README anchors its own.
	id, err := verify.NewShortCertificateIdentity(v.CosignOIDCIssuer, "", "", v.CosignIdentity)
	if err != nil {
		return nil, fmt.Errorf("build certificate identity: %w", err)
	}
	return []verify.PolicyOption{verify.WithCertificateIdentity(id)}, nil
}

type attachedBundle struct{ path, subject string }

// attachedBundles finds the sigstore bundles among what FetchReferrers
// downloaded, leaving out any that is attached to something else.
func attachedBundles(cfg *Config, result *Result, verifiers map[string]*signatureVerifier) []attachedBundle {
	var bundles []attachedBundle
	for _, ref := range result.Referrers {
		if ref.ArtifactType != CosignBundleArtifactType || verifiers[ref.Subject] == nil {
			continue
		}
		for _, name := range ref.Files {
			if name == "manifest.json" {
				continue
			}
			bundles = append(bundles, attachedBundle{filepath.Join(cfg.OutputDir, ref.Path, name), ref.Subject})
		}
	}
	return bundles
}

func hexDigestBytes(d digest.Digest) ([]byte, error) {
	raw, err := hex.DecodeString(d.Encoded())
	if err != nil {
		return nil, fmt.Errorf("decode digest %s: %w", d, err)
	}
	return raw, nil
}

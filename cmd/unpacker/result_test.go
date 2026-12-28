package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/Sifungurux/unpacker/internal/unpacker"
)

const goodKey = "../../internal/unpacker/testdata/cosign-v3-image-signature.pub"

// artifactRegistry serves one unsigned plain-file artifact and counts requests.
func artifactRegistry(t *testing.T) (ref string, requests *atomic.Int64) {
	t.Helper()
	inner := registry.New(registry.WithReferrersSupport(true))
	requests = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ref = srv.Listener.Addr().String() + "/test/app:v1"
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte("content"), types.OCILayer))
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.ConfigMediaType(mutate.MediaType(img, types.OCIManifestSchema1), "application/vnd.example.config.v1+json")
	if err := crane.Push(img, ref); err != nil {
		t.Fatal(err)
	}
	requests.Store(0)
	return ref, requests
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func TestRun_SuccessRecord(t *testing.T) {
	ref, _ := artifactRegistry(t)
	out := t.TempDir()
	if err := runCLI("-p", "-k", "-o", out, ref); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, out)
	if r.Error != nil || r.Digest == "" || r.Verification != nil || r.Referrers == nil {
		t.Errorf("result = %+v, want a digest, no error, no verification, an empty referrer list", r)
	}
	if !exists(filepath.Join(out, "image")) {
		t.Error("image/ missing after a successful run")
	}
}

// The refused digest used to be recorded next to the image/ of whatever ran
// before it, which is an accepted-looking tree under a refused digest.
func TestRun_RefusedSignatureRemovesEarlierImage(t *testing.T) {
	ref, _ := artifactRegistry(t)
	out := t.TempDir()
	if err := runCLI("-p", "-k", "-o", out, ref); err != nil {
		t.Fatal(err)
	}
	err := runCLI("-p", "-k", "-o", out, "--verify-cosign-key", goodKey, ref)
	if got := unpacker.ExitCode(err); got != unpacker.ExitVerification {
		t.Fatalf("exit code = %d (%v), want %d", got, err, unpacker.ExitVerification)
	}
	if exists(filepath.Join(out, "image")) {
		t.Error("image/ from the earlier run survived a refused one")
	}
	r := readResult(t, out)
	if r.Error == nil || r.Error.Stage != "verify" {
		t.Errorf("error = %+v, want stage verify", r.Error)
	}
	if r.Verification == nil || r.Verification.Verified || r.Verification.Error == "" {
		t.Errorf("verification = %+v, want an unverified record that says why", r.Verification)
	}
}

// A run that is killed cannot write anything on its way out, so the record has
// to say "unfinished" from the start.
func TestRun_UnfinishedRunDoesNotReadAsSuccess(t *testing.T) {
	addr, started := stalledRegistry(t)
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "result.json"), []byte(`{"image":"old","digest":"sha256:old"}`), 0644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runCLI("-p", "-k", "-o", out, "--timeout", "1s", addr+"/test/x:v1") }()
	<-started
	r := readResult(t, out)
	<-done
	if r.Error == nil || r.Image == "old" {
		t.Errorf("result.json mid-run = %+v, want this run marked unfinished", r)
	}
}

// Everything that can be decided without the registry is, and is recorded.
func TestRun_PreflightFailures(t *testing.T) {
	ref, requests := artifactRegistry(t)
	badRoot := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(badRoot, []byte("{not json"), 0644); err != nil {
		t.Fatal(err)
	}
	keyless := []string{"--verify-cosign-identity", ".*", "--verify-cosign-oidc-issuer", "https://issuer"}
	for name, tc := range map[string]struct {
		args       []string
		stage      string
		wantRecord bool // a verification record, saying it was asked for
	}{
		"contradictory flags":    {[]string{"-p", "--verify-cosign-identity", "x"}, "config", true},
		"bad timeout":            {[]string{"-p", "--timeout", "0s"}, "config", false},
		"no credentials":         {nil, "config", false},
		"unreadable key":         {[]string{"-p", "--verify-cosign-key", "/nonexistent.pub"}, "verify", true},
		"malformed trusted root": {append([]string{"-p", "--verify-trusted-root", badRoot}, keyless...), "verify", true},
		"identity is not a regex": {[]string{"-p", "--verify-trusted-root", badRoot,
			"--verify-cosign-identity", "(", "--verify-cosign-oidc-issuer", "https://issuer"}, "verify", true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range []string{"USERNAME", "PASSWORD", "UNPACKER_USERNAME", "UNPACKER_PASSWORD"} {
				t.Setenv(v, "")
			}
			requests.Store(0)
			out := filepath.Join(t.TempDir(), "not-created-yet")
			if err := runCLI(append(tc.args, "-k", "-o", out, ref)...); err == nil {
				t.Fatal("expected the run to be refused")
			} else if !strings.HasPrefix(err.Error(), tc.stage+": ") {
				t.Errorf("error = %q, want stage %s", err, tc.stage)
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("%d registry requests before the refusal", got)
			}
			r := readResult(t, out)
			if r.Error == nil || r.Error.Stage != tc.stage {
				t.Errorf("result.json error = %+v, want stage %s", r.Error, tc.stage)
			}
			if (r.Verification != nil) != tc.wantRecord {
				t.Errorf("verification = %+v, want present = %v: absent means nobody asked", r.Verification, tc.wantRecord)
			}
		})
	}
}

// A mistyped flag has not touched the registry and says nothing about the
// artifact, so it must not cost the output that is already there.
func TestRun_PreflightFailureKeepsEarlierImage(t *testing.T) {
	ref, _ := artifactRegistry(t)
	out := t.TempDir()
	if err := runCLI("-p", "-k", "-o", out, ref); err != nil {
		t.Fatal(err)
	}
	if err := runCLI("-p", "-k", "-o", out, "--verify-cosign-key", "/typo.pub", ref); err == nil {
		t.Fatal("expected a failure")
	}
	if !exists(filepath.Join(out, "image")) {
		t.Error("image/ was removed by a run that never started")
	}
}

package unpacker

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	digest "github.com/opencontainers/go-digest"
)

// credentialSink challenges every request for basic auth and records whether
// a password was ever sent.
func credentialSink(t *testing.T, tls bool) (addr string, leaked *atomic.Bool) {
	t.Helper()
	leaked = &atomic.Bool{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			leaked.Store(true)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewUnstartedServer(h)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), leaked
}

func dockerConfigFor(t *testing.T, addr string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	auth := base64.StdEncoding.EncodeToString([]byte("user:secret"))
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, addr, auth)), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The rule is about the transport, not about where the password came from or
// which client carries it. go-containerregistry also drops to plain HTTP by
// itself for localhost and private addresses, with no flag asking for that.
func TestCredentials_NeverCrossAnInsecureTransportUnasked(t *testing.T) {
	for _, source := range []string{"environment", "config"} {
		for _, tc := range []struct {
			name             string
			tls, insecure    bool
			allow, wantLeaks bool
		}{
			{name: "plain HTTP", tls: false},
			{name: "plain HTTP with --insecure", tls: false, insecure: true},
			{name: "unverified TLS with --insecure", tls: true, insecure: true},
			{name: "plain HTTP, allowed", insecure: true, allow: true, wantLeaks: true},
			{name: "unverified TLS, allowed", tls: true, insecure: true, allow: true, wantLeaks: true},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				addr, leaked := credentialSink(t, tc.tls)
				creds := &Credentials{Username: "user", Password: "secret"}
				if source == "config" {
					creds = &Credentials{ConfigPath: dockerConfigFor(t, addr)}
				}
				cfg := &Config{Image: addr + "/test/x:v1", OutputDir: t.TempDir(), Creds: creds,
					Insecure: tc.insecure, AllowInsecureCredentials: tc.allow}

				_, err := Pull(context.Background(), cfg)
				if err == nil {
					t.Fatal("this registry never accepts anything")
				}
				if _, refErr := FetchReferrers(context.Background(), cfg, digest.FromString("x").String()); refErr == nil {
					t.Error("expected the referrers query to fail too")
				}
				if got := leaked.Load(); got != tc.wantLeaks {
					t.Errorf("password sent = %v, want %v", got, tc.wantLeaks)
				}
				if tc.insecure && !tc.allow && !strings.Contains(err.Error(), "--insecure-allow-credentials") {
					t.Errorf("error = %q, want it to name the flag that permits this", err)
				}
			})
		}
	}
}

// --config used to reach only the crane client, so on a private registry the
// referrers query went out anonymously and verification could never pass.
func TestFetchReferrers_UsesConfigFileCredentials(t *testing.T) {
	inner := registry.New(registry.WithReferrersSupport(true))
	var locked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); locked.Load() && (user != "user" || pass != "secret") {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	cfg, _ := orasTestConfig(t, pushOCIArtifact(t, addr, "test/private"))
	subject := pushReferrer(t, cfg, "application/spdx+json", "sbom.json", []byte(testSBOM))
	locked.Store(true)

	cfg.Creds = &Credentials{ConfigPath: dockerConfigFor(t, addr)}
	cfg.AllowInsecureCredentials = true
	result, err := FetchReferrers(context.Background(), cfg, subject.Digest.String())
	if err != nil {
		t.Fatalf("FetchReferrers: %v", err)
	}
	if len(result.Referrers) != 1 {
		t.Errorf("referrers = %+v, want the SBOM", result.Referrers)
	}
}

// A config file with nothing for this registry sends nothing, so there is
// nothing to refuse.
func TestCredentials_UnrelatedConfigIsNotRefused(t *testing.T) {
	cfg, _ := orasTestConfig(t, pushOCIArtifact(t, startRegistry(t, ""), "test/anon"))
	cfg.Creds = &Credentials{ConfigPath: dockerConfigFor(t, "registry.example.com")}
	if _, err := Pull(context.Background(), cfg); err != nil {
		t.Errorf("Pull: %v", err)
	}
}

// oras reads "myorg/app" as a host called myorg; Docker, crane and the config
// file read it as a Docker Hub repository. A password looked up for one must
// not be bound to the other.
func TestNewOrasRepository_RefusesAnAmbiguousHost(t *testing.T) {
	hub := dockerConfigFor(t, "https://index.docker.io/v1/")
	for name, creds := range map[string]*Credentials{
		"config":      {ConfigPath: hub},
		"environment": {Username: "user", Password: "secret"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newOrasRepository(&Config{Image: "myorg/app:v1", Creds: creds}); err == nil {
				t.Error("expected a reference the two clients read differently to be refused")
			}
			if _, err := newOrasRepository(&Config{Image: "docker.io/myorg/app:v1", Creds: creds}); err != nil {
				t.Errorf("a spelled-out Docker Hub reference should work: %v", err)
			}
		})
	}
}

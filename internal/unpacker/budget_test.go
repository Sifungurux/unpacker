package unpacker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// The manifest is the first thing fetched and used to be read before any limit
// existed. The server declares a huge one and counts what it managed to send.
func TestPull_OversizedManifestIsRefusedBeforeReading(t *testing.T) {
	const declared = 64 << 20
	var sent, requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/manifests/") {
			return
		}
		requests.Add(1)
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Header().Set("Docker-Content-Digest", digest.FromString("x").String())
		w.Header().Set("Content-Length", fmt.Sprint(declared))
		chunk := make([]byte, 64<<10)
		for i := 0; i < declared; i += len(chunk) {
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg, _ := orasTestConfig(t, srv.Listener.Addr().String()+"/test/bigmanifest:v1")
	_, err := Pull(context.Background(), cfg)
	if !errors.Is(err, ErrLimit) {
		t.Errorf("error = %v, want a limit error", err)
	}
	// Socket buffers take some; the body as a whole must not have been read.
	if got := sent.Load(); got > declared/2 {
		t.Errorf("registry sent %d of %d bytes: the manifest was read before it was refused", got, declared)
	}
	// Falling back would hand the same manifest to a client with its own,
	// far larger, limit.
	if got := requests.Load(); got != 1 {
		t.Errorf("%d manifest requests, want no second attempt after a limit refusal", got)
	}
}

// remaining -= desc.Size on a negative size adds to the budget, so one such
// layer would pay for any number of others.
func TestDownloadBudget_RejectsNegativeSize(t *testing.T) {
	b := newDownloadBudget(Limits{MaxTotalBytes: 100, MaxFileBytes: 100})
	if err := b.charge(ocispec.Descriptor{Digest: digest.FromString("a"), Size: -1 << 40}); err == nil {
		t.Error("expected a negative size to be refused")
	}
	if b.remaining > 100 {
		t.Errorf("remaining = %d, a negative size widened the budget", b.remaining)
	}
}

// An image config is read into memory whole, so it is held to the manifest
// limit rather than to the one for layer blobs.
func TestPull_CraneRejectsOversizedConfig(t *testing.T) {
	m, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ocispec.MediaTypeImageManifest,
		"config": map[string]any{"mediaType": ocispec.MediaTypeImageConfig,
			"digest": digest.FromString("config").String(), "size": 100 << 20},
		"layers": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := orasTestConfig(t, hostileRegistry(t, m, nil)+"/test/bigconfig:v1")
	if _, err := Pull(context.Background(), cfg); !errors.Is(err, ErrLimit) {
		t.Errorf("error = %v, want a limit error for a 100 MiB image config", err)
	}
}

// The registry can answer the second client differently from the first, so the
// manifest limit has to hold on the crane path by itself. Without a declared
// length there is nothing to refuse up front, only a body to stop reading.
func TestPull_CraneManifestIsBounded(t *testing.T) {
	const total = 64 << 20
	for name, tc := range map[string]struct{ declared, redirect bool }{
		"declared length":   {declared: true},
		"undeclared length": {},
		"redirected":        {redirect: true},
	} {
		t.Run(name, func(t *testing.T) {
			var sent atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				isManifest := strings.Contains(r.URL.Path, "/manifests/")
				if !isManifest && r.URL.Path != "/elsewhere" {
					return
				}
				if isManifest && tc.redirect {
					http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
				if tc.declared {
					w.Header().Set("Content-Length", fmt.Sprint(total))
				}
				chunk := make([]byte, 64<<10)
				for i := 0; i < total; i += len(chunk) {
					n, err := w.Write(chunk)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}))
			defer srv.Close()
			cfg, _ := orasTestConfig(t, srv.Listener.Addr().String()+"/test/x:v1")
			if _, err := pullWithCrane(context.Background(), cfg); !errors.Is(err, ErrLimit) {
				t.Errorf("error = %v, want a limit error", err)
			}
			if got := sent.Load(); got > total/2 {
				t.Errorf("read %d of %d bytes", got, total)
			}
		})
	}
}

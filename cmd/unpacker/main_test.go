package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Sifungurux/unpacker/internal/unpacker"
)

// stalledRegistry accepts requests and never answers them. started receives a
// value once a request has arrived.
func stalledRegistry(t *testing.T) (addr string, started <-chan struct{}) {
	t.Helper()
	release, arrived := make(chan struct{}), make(chan struct{}, 100)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	// Close waits for handlers, so they have to be let go first.
	t.Cleanup(func() { close(release); srv.Close() })
	return srv.Listener.Addr().String(), arrived
}

func runCLI(args ...string) error {
	cmd := rootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	return cmd.ExecuteContext(context.Background())
}

func readResult(t *testing.T, dir string) unpacker.Result {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		t.Fatalf("no result.json: %v", err)
	}
	var r unpacker.Result
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func assertInterrupted(t *testing.T, err error, out, wantText string, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatal("expected the run to fail")
	}
	if !strings.Contains(err.Error(), wantText) {
		t.Errorf("error = %q, want it to say %q", err, wantText)
	}
	if got := unpacker.ExitCode(err); got != wantCode {
		t.Errorf("exit code = %d, want %d", got, wantCode)
	}
	if r := readResult(t, out); r.Error == nil || !strings.Contains(r.Error.Message, wantText) {
		t.Errorf("result.json error = %+v, want it to say %q", r.Error, wantText)
	}
	if _, err := os.Stat(filepath.Join(out, ".image.staging")); !os.IsNotExist(err) {
		t.Error(".image.staging survived")
	}
	if _, err := os.Stat(filepath.Join(out, "tmp")); err != nil {
		t.Errorf("tmp/ should be kept for debugging: %v", err)
	}
}

func TestTimeout_StalledRegistry(t *testing.T) {
	addr, _ := stalledRegistry(t)
	out := t.TempDir()
	start := time.Now()
	err := runCLI("-p", "-k", "-o", out, "--timeout", "300ms", addr+"/test/x:v1")
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s with a 300ms timeout", took)
	}
	assertInterrupted(t, err, out, "--timeout", unpacker.ExitTimeout)
}

func TestSignal_IsNamed(t *testing.T) {
	addr, started := stalledRegistry(t)
	out := t.TempDir()
	go func() {
		<-started
		syscall.Kill(os.Getpid(), syscall.SIGTERM) //nolint:errcheck // the test fails on its own if this does
	}()
	err := runCLI("-p", "-k", "-o", out, "--timeout", "20s", addr+"/test/x:v1")
	assertInterrupted(t, err, out, "terminated", unpacker.ExitFailure)
	if strings.Contains(err.Error(), "--timeout") {
		t.Errorf("error = %q: a signal should not read as a timeout", err)
	}
}

func TestTimeout_MustBePositive(t *testing.T) {
	if err := runCLI("-p", "-o", t.TempDir(), "--timeout", "0s", "localhost:1/x:v1"); err == nil ||
		!strings.Contains(err.Error(), "--timeout") {
		t.Errorf("error = %v, want --timeout 0 refused rather than read as unlimited", err)
	}
}

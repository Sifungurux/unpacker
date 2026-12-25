package unpacker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Signals are captured, so a phase that ignores the context is a phase Ctrl-C
// cannot stop. Each unpack path has to notice, and leave nothing behind.
func TestUnpack_StopsWhenCancelled(t *testing.T) {
	archive, err := os.ReadFile(makeTarGzEntries(t, tarEntry{name: "a.txt", body: []byte("a")}))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		blob    []byte
		allowed []string
	}{
		"tar":   {archive, []string{"flux"}},
		"umoci": {archive, []string{"helm"}},
		"copy":  {bytes.Repeat([]byte("x"), 1024), []string{"flux"}},
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := artifactOf(t, testLayer{title: "blob", content: tc.blob})
			out := t.TempDir()
			if err := os.MkdirAll(filepath.Join(out, "tmp"), 0755); err != nil {
				t.Fatal(err)
			}
			for path, data := range map[string][]byte{"manifest.json": m, "tmp/blob": tc.blob} {
				if err := os.WriteFile(filepath.Join(out, path), data, 0644); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := Unpack(ctx, &Config{OutputDir: out, AllowedTypes: tc.allowed}); !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want context.Canceled", err)
			}
			for _, dir := range []string{"image", ".image.staging"} {
				if _, err := os.Stat(filepath.Join(out, dir)); !os.IsNotExist(err) {
					t.Errorf("%s exists after a cancelled unpack", dir)
				}
			}
		})
	}
}

func TestVerify_StopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := &Config{OutputDir: t.TempDir(), Verify: VerifyConfig{
		CosignIdentity: ".*", CosignOIDCIssuer: "x", TUFMirror: "http://127.0.0.1:1"}}
	if _, err := Verify(ctx, cfg, realCosignSubject, &Result{}); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

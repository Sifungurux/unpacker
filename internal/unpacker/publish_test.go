package unpacker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// umoci reproduces an image's modes, and base images do ship read-only
// directories with files in them. RemoveAll cannot empty one, so the next run
// into the same output directory failed with the old tree half gone.
func TestUnpack_ReplacesAnImageWithReadOnlyDirs(t *testing.T) {
	archive := makeTarGzEntries(t, tarEntry{name: "new.txt", body: []byte("new")})
	out := stageArtifact(t, []map[string]any{fluxLayer("a.tgz")}, map[string]string{"a.tgz": archive})
	// image/ from the last run, and both leftovers a crash can leave
	for _, dir := range []string{"image", ".image.staging", ".image.previous"} {
		locked := filepath.Join(out, dir, "etc", "pki")
		if err := os.MkdirAll(locked, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "old.pem"), nil, 0444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(locked, 0755) }) //nolint:errcheck // gone when the test passes
	}

	if _, err := Unpack(context.Background(), &Config{OutputDir: out, AllowedTypes: []string{"flux"}}); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(out, "image"))
	if err != nil || len(entries) != 1 || entries[0].Name() != "new.txt" {
		t.Errorf("image/ = %v (%v), want only new.txt", entries, err)
	}
	for _, dir := range []string{".image.staging", ".image.previous"} {
		if _, err := os.Stat(filepath.Join(out, dir)); !os.IsNotExist(err) {
			t.Errorf("%s was left behind", dir)
		}
	}
}

// Clearing permissions must stay inside the tree being removed.
func TestRemoveTree_DoesNotFollowLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0500); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(t.TempDir(), "tree")
	if err := os.MkdirAll(filepath.Join(tree, "locked"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(tree, "locked", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(tree, "locked"), 0555); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(tree); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(outside); err != nil || fi.Mode().Perm() != 0500 {
		t.Errorf("the link's target changed: %v %v", fi, err)
	}
}

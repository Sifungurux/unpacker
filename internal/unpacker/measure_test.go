package unpacker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The meter mirrors how umoci treats links and whiteouts. Hold it to that:
// apply random hostile layers with the real umoci, and compare.
func TestImageMeter_NeverCountsLessThanUmociMakes(t *testing.T) {
	if _, err := exec.LookPath("umoci"); err != nil {
		t.Skip("umoci is not installed")
	}
	// Few names, so that entries keep landing on each other.
	names := []string{"a", "b", "s", "a/b", "a/s", "s/a", "s/s", "b/a/s", "s/b/a", "a/b/s/a"}
	targets := []string{"a", "b", "/a", "../b", "a/s", "x/y/z", "/p/q/r/t", "../../a/b", "s/deep/er", "/"}
	compared := 0
	for seed := range 150 {
		rng := rand.New(rand.NewSource(int64(seed)))
		var layers [][]byte
		var log, linked []string
		for n := range 3 {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for i := range 4 {
				name := names[rng.Intn(len(names))]
				hdr := &tar.Header{Name: name, Mode: 0755}
				kind := rng.Intn(9)
				if kind == 3 && len(linked) == 0 {
					kind = 0
				}
				switch kind {
				case 0, 1, 2:
					hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, targets[rng.Intn(len(targets))]
					linked = append(linked, name)
				case 3: // to something that is, or was, a symlink
					hdr.Typeflag, hdr.Linkname = tar.TypeLink, linked[rng.Intn(len(linked))]
				case 4:
					hdr.Typeflag = tar.TypeDir
				case 5:
					hdr.Name = filepath.Join(filepath.Dir(name), ".wh."+filepath.Base(name))
				case 6:
					hdr.Name = name + "/.wh..wh..opq"
				default:
					hdr.Name = fmt.Sprintf("%s/f%d%d", name, n, i)
				}
				if err := tw.WriteHeader(hdr); err != nil {
					t.Fatal(err)
				}
				log = append(log, fmt.Sprintf("%d %c %s -> %s", n, max(hdr.Typeflag, '0'), hdr.Name, hdr.Linkname))
			}
			tw.Close()
			layers = append(layers, buf.Bytes())
		}
		cfg := pullImage(t, layers...)
		tmp := filepath.Join(cfg.OutputDir, "tmp")
		manifest, err := os.ReadFile(filepath.Join(cfg.OutputDir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseLayers(manifest)
		if err != nil {
			t.Fatal(err)
		}
		m := newImageMeter(1 << 40)
		for _, l := range parsed {
			if err = m.measureLayer(context.Background(), tmp, l); err != nil {
				break
			}
		}
		dest := filepath.Join(cfg.OutputDir, "deeper", "rootfs")
		if err := os.Mkdir(filepath.Dir(dest), 0755); err != nil {
			t.Fatal(err)
		}
		umociErr := runUmoci(context.Background(), tmp, dest)
		if err != nil {
			if umociErr == nil {
				t.Errorf("seed %d: the meter refused what umoci accepts: %v\n%v", seed, err, log)
			}
			continue
		}
		made := int64(-1)                                                                     // the root is not an entry. A failed run counts too: it wrote what it wrote
		filepath.WalkDir(dest, func(string, fs.DirEntry, error) error { made++; return nil }) //nolint:errcheck // counting
		if counted := (1<<40 - m.remaining) / entryCost; made > counted {
			t.Errorf("seed %d: umoci made %d entries, the meter counted %d\n%v", seed, made, counted, log)
		}
		// Stronger than the count: every link umoci left is where the meter says.
		if umociErr == nil {
			compared++
			got := map[string]string{}
			filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error { //nolint:errcheck // comparing
				if err == nil && d.Type()&fs.ModeSymlink != 0 {
					got[p[len(dest):]], _ = os.Readlink(p)
				}
				return nil
			})
			same := len(got) == len(m.links)
			for p, l := range m.links {
				same = same && got[p] == l.target
			}
			if !same {
				t.Errorf("seed %d: links differ\numoci: %v\nmeter: %v\n%v", seed, got, m.links, log)
			}
		}
	}
	t.Logf("compared %d images that umoci unpacked in full", compared)
	if compared < 20 {
		t.Errorf("only %d images survived umoci, too few to mean anything", compared)
	}
}

func TestImageMeter_RefusesLinkLoops(t *testing.T) {
	m := newImageMeter(1 << 30)
	for _, hdr := range []*tar.Header{
		{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "b"},
		{Name: "b", Typeflag: tar.TypeSymlink, Linkname: "a"},
	} {
		if err := m.entry(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.entry(&tar.Header{Name: "a/f"}); err == nil || errors.Is(err, ErrLimit) {
		t.Errorf("error = %v, want the loop refused", err)
	}
}

// The meter must not cost more than what it guards against. A link that
// contains itself grows with every step it is followed.
func TestImageMeter_FollowingLinksIsCheap(t *testing.T) {
	for name, target := range map[string]string{
		"grows as it is followed": "s/" + strings.Repeat("a/", 20),
		"longer than any path":    strings.Repeat("a/", 500_000),
	} {
		t.Run(name, func(t *testing.T) {
			m := newImageMeter(1 << 40)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := m.entry(&tar.Header{Name: "s", Typeflag: tar.TypeSymlink, Linkname: target})
			if err == nil {
				err = m.entry(&tar.Header{Name: "s/f"})
			}
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Error("umoci cannot create this, so it should be refused")
			}
			if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 32 {
				t.Errorf("allocated %d MiB for two entries", used)
			}
		})
	}
}

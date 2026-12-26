package unpacker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"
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
			want := map[string]string{}
			for p := range m.links {
				if l, ok := m.linkAt(p); ok {
					want[p] = l.target
				}
			}
			same := maps.Equal(got, want)
			if !same {
				t.Errorf("seed %d: links differ\numoci: %v\nmeter: %v\n%v", seed, got, want, log)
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

// Names are as long as the registry likes, and are taken apart piece by piece.
func TestImageMeter_LongNamesAreCheap(t *testing.T) {
	for name, hdr := range map[string]*tar.Header{
		"the first link":   {Name: strings.Repeat("a/", 5000) + "s", Typeflag: tar.TypeSymlink, Linkname: "x"},
		"a file":           {Name: strings.Repeat("a/", 500_000) + "f"},
		"links to links":   {Name: strings.Repeat("s/", 1500) + "f"},
		"hard link target": {Name: "h", Typeflag: tar.TypeLink, Linkname: strings.Repeat("a/", 500_000) + "f"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newImageMeter(1 << 40)
			m.ignoresCase = true
			if name != "the first link" { // with none there is nothing to follow, and a shortcut
				if err := m.entry(&tar.Header{Name: "s", Typeflag: tar.TypeSymlink, Linkname: strings.Repeat("b/", 800) + strings.Repeat("../", 800)}); err != nil {
					t.Fatal(err)
				}
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := m.entry(hdr)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Error("no system accepts this path, so it should be refused")
			}
			if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 64 {
				t.Errorf("allocated %d MiB for one entry", used)
			}
		})
	}
}

func TestImageMeter_RefusesAnotherSpellingOfALink(t *testing.T) {
	for name, spellings := range map[string][2]string{
		"case":                  {"dir/s", "DIR/S"},
		"composition":           {"caf\u00e9/s", "cafe\u0301/s"},
		"ignored by HFS+":       {"dir/s", "dir/s\u200d"},
		"a directory above one": {"dir/s", "Dir/other"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, ignores := range []bool{true, false} {
				m := newImageMeter(1 << 40)
				m.ignoresCase = ignores
				if err := m.entry(&tar.Header{Name: spellings[0], Typeflag: tar.TypeSymlink, Linkname: "x"}); err != nil {
					t.Fatal(err)
				}
				if err := m.entry(&tar.Header{Name: spellings[1] + "/f"}); (err != nil) != ignores {
					t.Errorf("file system ignores case: %v, error = %v", ignores, err)
				}
			}
		})
	}
}

func liveHeap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// The limit is for a disk. What the meter remembers has to fit in memory.
func TestImageMeter_RemembersABoundedAmount(t *testing.T) {
	t.Run("long paths", func(t *testing.T) {
		m := newImageMeter(1 << 40)
		deep := strings.Repeat(strings.Repeat("d", 200)+"/", 20)
		err := m.entry(&tar.Header{Name: "s", Typeflag: tar.TypeSymlink, Linkname: deep})
		for i := 0; err == nil && i < 100_000; i++ {
			err = m.entry(&tar.Header{Name: fmt.Sprintf("s/%d", i), Typeflag: tar.TypeSymlink, Linkname: "x"})
		}
		if !errors.Is(err, ErrLimit) {
			t.Errorf("error = %v after 400 MB of paths, want a limit error", err)
		}
	})
	// archive/tar hands out pieces of the whole extended header, up to 1 MiB.
	t.Run("large headers", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for i := range 60 {
			if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("s%d", i), Typeflag: tar.TypeSymlink, Linkname: strings.Repeat("x", 150),
				PAXRecords: map[string]string{"TEST.pad": strings.Repeat("p", 900<<10)}}); err != nil {
				t.Fatal(err)
			}
		}
		tw.Close()
		before := liveHeap()
		m := newImageMeter(1 << 40)
		if err := m.measureTar(context.Background(), tar.NewReader(bytes.NewReader(buf.Bytes()))); err != nil {
			t.Fatal(err)
		}
		if kept := (liveHeap() - before) >> 20; kept > 5 {
			t.Errorf("60 short links keep %d MiB alive", kept)
		}
		runtime.KeepAlive(m)
		runtime.KeepAlive(&buf)
	})
}

// Ask the file system itself which names it takes for the same.
func TestSpelling_CoversWhatThisFileSystemFolds(t *testing.T) {
	dir := t.TempDir()
	if ignores, err := dirIgnoresCase(dir); err != nil || !ignores {
		t.Skipf("this file system tells names apart (%v)", err)
	}
	collisions := 0
	for r := rune(0x80); r < 0x1F000; r++ {
		if !unicode.In(r, unicode.Lu, unicode.Ll, unicode.Lt, unicode.M, unicode.Nl, unicode.So) {
			continue
		}
		name := "x" + string(r)
		p := filepath.Join(dir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.WriteString(name) //nolint:errcheck // read back below
			f.Close()
			continue
		}
		if !errors.Is(err, fs.ErrExist) {
			continue
		}
		collisions++
		other, _ := os.ReadFile(p)
		if (spelling{}).child(name) != (spelling{}).child(string(other)) {
			t.Errorf("%+q and %+q are one file here, and two to the meter", name, other)
		}
	}
	t.Logf("%d names collided", collisions)
}

// A layer can replace or delete links as often as it likes, so doing that must
// not mean going through all the others.
func TestImageMeter_ReplacingLinksIsCheap(t *testing.T) {
	const n = 20_000
	link := func(name string) *tar.Header {
		return &tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: "x"}
	}
	for name, again := range map[string]func(i int) *tar.Header{
		"by a link":   func(i int) *tar.Header { return link(fmt.Sprintf("d%d/s", i)) },
		"by a file":   func(i int) *tar.Header { return &tar.Header{Name: fmt.Sprintf("d%d/s", i)} },
		"by deletion": func(i int) *tar.Header { return &tar.Header{Name: fmt.Sprintf(".wh.d%d", i)} },
		"by nothing":  func(int) *tar.Header { return &tar.Header{Name: ".wh..wh..opq"} },
	} {
		t.Run(name, func(t *testing.T) {
			m := newImageMeter(1 << 40)
			start := time.Now()
			for i := range 2 * n {
				hdr := link(fmt.Sprintf("d%d/s", i))
				if i >= n {
					if i == n {
						m.beginLayer()
					}
					hdr = again(i - n)
				}
				if err := m.entry(hdr); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(start); took > 3*time.Second {
					t.Fatalf("%v for %d entries", took, i)
				}
			}
		})
	}
}

// umoci remembers every path of a layer until it is done with that layer.
func TestImageMeter_BoundsThePathsUmociRemembers(t *testing.T) {
	m := newImageMeter(1 << 40)
	dir := strings.Repeat(strings.Repeat("d", 200)+"/", 19)
	files := func(n int) (err error) {
		for i := 0; err == nil && i < n; i++ {
			err = m.entry(&tar.Header{Name: fmt.Sprintf("%s%d", dir, i)})
		}
		return err
	}
	for range 3 { // it starts afresh for every layer
		m.beginLayer()
		if err := files(50_000); err != nil {
			t.Fatalf("refused 200 MB of paths in a layer: %v", err)
		}
	}
	m.beginLayer()
	if err := files(300_000); !errors.Is(err, ErrLimit) {
		t.Errorf("error = %v after 1.1 GB of paths in one layer, want a limit error", err)
	}
}

func TestImageMeter_ChargesWhatAttributesTake(t *testing.T) {
	hdr := &tar.Header{Name: "f", PAXRecords: map[string]string{}}
	for i := range 6000 {
		hdr.PAXRecords[fmt.Sprintf("SCHILY.xattr.user.%05d%s", i, strings.Repeat("n", 100))] = "v"
	}
	m := newImageMeter(1 << 40)
	if err := m.entry(hdr); err != nil {
		t.Fatal(err)
	}
	const onDisk = 113 << 20 / 80 // 80 such files took 113 MiB on APFS
	if charged := 1<<40 - m.remaining; charged < onDisk {
		t.Errorf("charged %d bytes for what takes %d", charged, onDisk)
	}
}

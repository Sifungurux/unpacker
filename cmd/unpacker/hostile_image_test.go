package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/klauspost/compress/zstd"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func plainTar(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, hdr := range headers {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	return buf.Bytes()
}

// imageOf serves an image as v1. blobs are the layers as sent, tars what each
// one decompresses to.
func (r *lyingRegistry) imageOf(mediaType string, blobs, tars [][]byte) {
	var layers, diffIDs []string
	for i := range blobs {
		layers = append(layers, descriptor(mediaType, r.blob(blobs[i]), len(blobs[i])))
		diffIDs = append(diffIDs, fmt.Sprintf("%q", digest.FromBytes(tars[i])))
	}
	config := fmt.Appendf(nil, `{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%s]}}`, strings.Join(diffIDs, ","))
	r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest,
		body: manifestOf(ocispec.MediaTypeImageConfig, r.blob(config), len(config), layers...)}
}

func requireUmoci(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("umoci"); err != nil {
		t.Skip("umoci is not installed")
	}
}

// umoci turns a whiteout called ".wh..." into "delete ..". Its root filesystem
// was a direct child of the output directory, so that deleted everything the
// user had there, and the default output directory is the current one.
func TestCLI_WhiteoutCannotDeleteTheOutputDir(t *testing.T) {
	requireUmoci(t)
	hello := &tar.Header{Name: "hello", Mode: 0644}
	for name, entries := range map[string][]*tar.Header{
		"parent":                {{Name: ".wh...", Mode: 0644}},
		"parent, then content":  {{Name: "nope/.wh...", Mode: 0644}, {Name: ".wh...", Mode: 0644}, hello},
		"the root itself":       {{Name: ".wh..", Mode: 0644}, hello},
		"the root from a child": {{Name: "nope/.wh...", Mode: 0644}, hello},
	} {
		t.Run(name, func(t *testing.T) {
			r := newLyingRegistry(t)
			layer := plainTar(t, entries...)
			r.imageOf(ocispec.MediaTypeImageLayer, [][]byte{layer}, [][]byte{layer})
			out := filepath.Join(t.TempDir(), "several", "levels", "down")
			precious := filepath.Join(out, "src", "main.go")
			if err := os.MkdirAll(filepath.Dir(precious), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(precious, []byte("mine"), 0644); err != nil {
				t.Fatal(err)
			}
			err := runCLI("-p", "-o", out, r.addr+"/a:v1")
			if _, statErr := os.Stat(precious); statErr != nil {
				t.Errorf("the user's file is gone: %v", statErr)
			}
			assertNoImage(t, out, err)
		})
	}
}

// Moving a directory to another parent needs write permission on it.
func TestCLI_ReadOnlyRootIsPublished(t *testing.T) {
	requireUmoci(t)
	r := newLyingRegistry(t)
	layer := plainTar(t, &tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0555}, &tar.Header{Name: "hello", Mode: 0644})
	r.imageOf(ocispec.MediaTypeImageLayer, [][]byte{layer}, [][]byte{layer})
	out := t.TempDir()
	for range 2 { // the second run has to replace it
		if err := runCLI("-p", "-o", out, r.addr+"/a:v1"); err != nil {
			t.Fatal(err)
		}
	}
	image := filepath.Join(out, "image")
	if fi, err := os.Stat(image); err != nil || fi.Mode().Perm() != 0555 {
		t.Errorf("image/ = %v, %v, want mode 0555 as the image says", fi, err)
	}
	os.Chmod(image, 0755) //nolint:errcheck // so that TempDir can clean up
}

func zstdOf(t *testing.T, window int, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf, zstd.WithWindowSize(window), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	w.Write(content) //nolint:errcheck // in memory
	w.Flush()        //nolint:errcheck // so the header states a window and not a size
	w.Close()
	return buf.Bytes()
}

// umoci reads past the end of the tar, and never frees a zstd decoder.
func TestCLI_ZstdWindowsAreBoundedForUmoci(t *testing.T) {
	requireUmoci(t)
	small := plainTar(t, &tar.Header{Name: "hello", Mode: 0644})
	junk := make([]byte, 1024)
	repeat := func(b []byte, n int) (out [][]byte) {
		for range n {
			out = append(out, b)
		}
		return out
	}
	for name, tc := range map[string]struct {
		blob, tar []byte
		layers    int
		refused   bool
	}{
		"huge window after the tar": {append(zstdOf(t, 1<<20, small), zstdOf(t, zstd.MaxWindowSize, junk)...),
			append(bytes.Clone(small), junk...), 1, true},
		"large windows in many layers": {zstdOf(t, 64<<20, small), small, 60, true},
		"ordinary windows":             {zstdOf(t, 8<<20, small), small, 60, false},
		"one large window":             {zstdOf(t, 128<<20, small), small, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newLyingRegistry(t)
			r.imageOf(ocispec.MediaTypeImageLayerZstd, repeat(tc.blob, tc.layers), repeat(tc.tar, tc.layers))
			out := t.TempDir()
			err := runCLI("-p", "-o", out, r.addr+"/a:v1")
			if !tc.refused {
				if err != nil {
					t.Errorf("an ordinary image was refused: %v", err)
				}
				return
			}
			assertNoImage(t, out, err)
			assertLimit(t, err)
		})
	}
}

// umoci follows the image's own symlinks and creates what they point at.
func TestCLI_SymlinksCannotHideDirectories(t *testing.T) {
	requireUmoci(t)
	deep := strings.Repeat("a/", 200)
	link := func(name, target string, kind byte) *tar.Header {
		return &tar.Header{Name: name, Linkname: target, Typeflag: kind, Mode: 0777}
	}
	var direct, hard, swapped []*tar.Header
	hard = append(hard, link("long", deep, tar.TypeSymlink))
	swapped = append(swapped, link("s", "x/"+deep, tar.TypeSymlink))
	for i := range 10 {
		direct = append(direct, link(fmt.Sprintf("s%d", i), fmt.Sprintf("d%d/%s", i, deep), tar.TypeSymlink),
			&tar.Header{Name: fmt.Sprintf("s%d/f", i), Mode: 0644})
		hard = append(hard, link(fmt.Sprintf("h%d/l", i), "long", tar.TypeLink),
			&tar.Header{Name: fmt.Sprintf("h%d/l/f", i), Mode: 0644})
		swapped = append(swapped, link("x", fmt.Sprintf("d%d", i), tar.TypeSymlink), &tar.Header{Name: "s/f", Mode: 0644})
	}
	cases := map[string][]*tar.Header{"direct": direct, "through hard links": hard, "through a swapped link": swapped}
	// Where a file system ignores case, S is the link s.
	probe := t.TempDir()
	if err := os.WriteFile(filepath.Join(probe, "probe"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(probe, "PROBE")); err == nil {
		for i := range 10 {
			cases["in another case"] = append(cases["in another case"],
				link(fmt.Sprintf("s%d", i), fmt.Sprintf("d%d/%s", i, deep), tar.TypeSymlink),
				&tar.Header{Name: fmt.Sprintf("S%d/f", i), Mode: 0644})
		}
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			r := newLyingRegistry(t)
			layer := plainTar(t, headers...)
			r.imageOf(ocispec.MediaTypeImageLayer, [][]byte{layer}, [][]byte{layer})
			out := t.TempDir()
			err := runCLI("-p", "-o", out, "--max-image-bytes", "4096000", r.addr+"/a:v1") // 1000 entries
			made := 0
			filepath.WalkDir(filepath.Join(out, "image"), func(string, fs.DirEntry, error) error { made++; return nil }) //nolint:errcheck // counting
			if made > 1000 {
				t.Errorf("made %d entries under a limit worth 1000", made)
			}
			if name == "in another case" {
				assertNoImage(t, out, err) // refused for what it is, not for its size
				return
			}
			assertLimit(t, err)
		})
	}
}

func TestCLI_DeviceNodesAreRecordedAsOmitted(t *testing.T) {
	requireUmoci(t)
	r := newLyingRegistry(t)
	layer := plainTar(t, &tar.Header{Name: "disk", Typeflag: tar.TypeBlock, Mode: 0644})
	r.imageOf(ocispec.MediaTypeImageLayer, [][]byte{layer}, [][]byte{layer})
	out := t.TempDir()
	if err := runCLI("-p", "-o", out, r.addr+"/a:v1"); err != nil {
		t.Fatal(err)
	}
	if got := readResult(t, out).Omitted; len(got) != 1 || !strings.Contains(got[0], "block device x1") {
		t.Errorf("omitted = %q, want the block device", got)
	}
}

func gzipOf(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(content) //nolint:errcheck // in memory
	w.Close()
	return buf.Bytes()
}

// The registry picks the names, so it must not matter which one sorts first.
func TestCLI_FileNamesDoNotDecideWhatIsAnArchive(t *testing.T) {
	archive := gzipOf(t, plainTar(t, &tar.Header{Name: "inner", Mode: 0644}))
	for _, name := range []string{"0.txt", "z.txt"} {
		t.Run(name, func(t *testing.T) {
			r := newLyingRegistry(t)
			titled := func(mediaType, title string, body []byte) string {
				return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"annotations":{"org.opencontainers.image.title":%q}}`,
					mediaType, r.blob(body), len(body), title)
			}
			r.content["manifests/v1"] = served{contentType: ocispec.MediaTypeImageManifest,
				body: manifestOf("application/vnd.example.config", r.blob([]byte("{}")), 2,
					titled("application/vnd.example.content.v1.tar+gzip", "app.tgz", archive), titled("text/plain", name, []byte("hi")))}
			out := t.TempDir()
			assertNoImage(t, out, runCLI("-p", "-k", "-o", out, r.addr+"/a:v1"))
		})
	}
}

// Where case is ignored one of these overwrites, or deletes, the other.
func TestCLI_NamesThatClashAreRecordedAsOmitted(t *testing.T) {
	file := func(name string) *tar.Header { return &tar.Header{Name: name, Mode: 0644} }
	dir := func(name string) *tar.Header { return &tar.Header{Name: name, Mode: 0755, Typeflag: tar.TypeDir} }
	probe := t.TempDir()
	if err := os.WriteFile(filepath.Join(probe, "probe"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(filepath.Join(probe, "PROBE"))
	ignoresCase := err == nil
	for name, tc := range map[string]struct {
		layers    [][]*tar.Header
		clash     bool
		imageOnly bool
	}{
		"files":                 {layers: [][]*tar.Header{{file("d/Values"), file("d/values")}}, clash: true},
		"files in two layers":   {layers: [][]*tar.Header{{file("Values")}, {file("values")}}, clash: true},
		"files in a directory":  {layers: [][]*tar.Header{{file("D/f"), file("d/f")}}, clash: true},
		"a whiteout":            {layers: [][]*tar.Header{{file("Dir/f")}, {file(".wh.dir")}}, clash: true, imageOnly: true},
		"a directory last":      {layers: [][]*tar.Header{{file("Values"), dir("values")}}, clash: true, imageOnly: true},
		"a file made directory": {layers: [][]*tar.Header{{dir("Values")}, {file("Values")}, {dir("values")}}, clash: true, imageOnly: true},
		"joined, then deleted":  {layers: [][]*tar.Header{{file("D/a"), file("d/b")}, {file(".wh.D")}}, clash: true, imageOnly: true},
		"joined, then replaced": {layers: [][]*tar.Header{{file("D/a"), file("d/b")}, {file("D")}}, clash: true, imageOnly: true},
		"directories, listed":   {layers: [][]*tar.Header{{dir("D"), dir("d")}}},
		"the same file twice":   {layers: [][]*tar.Header{{file("f"), file("f")}}},
		"directories that join": {layers: [][]*tar.Header{{file("D/a"), file("d/b")}}},
	} {
		for _, kind := range []string{"artifact", "image"} {
			if tc.imageOnly && kind != "image" {
				continue
			}
			t.Run(name+"/"+kind, func(t *testing.T) {
				r := newLyingRegistry(t)
				mediaType := "application/vnd.cncf.helm.chart.content.v1.tar"
				if kind == "image" {
					requireUmoci(t)
					mediaType = ocispec.MediaTypeImageLayer
				}
				var layers [][]byte
				for _, headers := range tc.layers {
					layers = append(layers, plainTar(t, headers...))
				}
				r.imageOf(mediaType, layers, layers)
				out := t.TempDir()
				if err := runCLI("-p", "-o", out, r.addr+"/a:v1"); err != nil {
					t.Fatal(err)
				}
				want := tc.clash && ignoresCase
				if got := readResult(t, out).Omitted; (len(got) == 1) != want {
					t.Errorf("omitted = %q, want a clash: %v", got, want)
				}
			})
		}
	}
}

// go-containerregistry parses the manifest again for every layer. Doing that for
// all of them at once let two limits multiply: the size and the layer count.
func TestCLI_LayersDoNotEachHoldTheManifest(t *testing.T) {
	requireUmoci(t)
	var keys strings.Builder
	for i := 0; keys.Len() < 1<<20; i++ {
		fmt.Fprintf(&keys, `"%x":"",`, i)
	}
	annotations := `"annotations":{` + strings.TrimSuffix(keys.String(), ",") + `},`
	for name, tc := range map[string]struct {
		layers int
		first  string // what comes first in the manifest
	}{
		"many keys":                {100, annotations},
		"many keys, then replaced": {100, strings.TrimSuffix(annotations, ",") + `,"annotations":null,`},
		// Two bytes that become a descriptor, in a list that is then replaced.
		"many empty layers, then replaced": {30, `"layers":[` + strings.Repeat("{},", 700_000) + `{}],`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newLyingRegistry(t)
			layer := plainTar(t, &tar.Header{Name: "f", Mode: 0644})
			var blobs [][]byte
			for range tc.layers {
				blobs = append(blobs, layer)
			}
			r.imageOf(ocispec.MediaTypeImageLayer, blobs, blobs)
			m := r.content["manifests/v1"]
			m.body = append([]byte("{"+tc.first), m.body[1:]...)
			r.content["manifests/v1"] = m

			var peak uint64
			stop, stopped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stopped)
				for {
					var mem runtime.MemStats
					runtime.ReadMemStats(&mem)
					peak = max(peak, mem.HeapAlloc)
					select {
					case <-stop:
						return
					case <-time.After(2 * time.Millisecond):
					}
				}
			}()
			err := runCLI("-p", "-o", t.TempDir(), r.addr+"/a:v1")
			close(stop)
			<-stopped
			t.Logf("peak heap %d MiB", peak>>20)
			if err != nil {
				t.Error(err)
			}
			if peak > 600<<20 {
				t.Errorf("used %d MiB for a manifest of %d KiB", peak>>20, len(m.body)>>10)
			}
		})
	}
}

// The names of extended attributes end up on disk as much as their values.
func TestCLI_AttributeNamesCountTowardsTheImageLimit(t *testing.T) {
	requireUmoci(t)
	var headers []*tar.Header
	for i := range 20 {
		hdr := &tar.Header{Name: fmt.Sprintf("f%d", i), Mode: 0644, PAXRecords: map[string]string{}}
		for a := range 6000 {
			hdr.PAXRecords[fmt.Sprintf("SCHILY.xattr.user.%05d%s", a, strings.Repeat("n", 100))] = "v"
		}
		headers = append(headers, hdr)
	}
	r := newLyingRegistry(t)
	layer := plainTar(t, headers...)
	r.imageOf(ocispec.MediaTypeImageLayer, [][]byte{layer}, [][]byte{layer})
	out := t.TempDir()
	err := runCLI("-p", "-o", out, "--max-image-bytes", "1048576", r.addr+"/a:v1") // the names are 13 MB
	assertNoImage(t, out, err)
	assertLimit(t, err)
}

// Parsing does not look at a context, so something has to between the layers.
func TestCLI_TimeoutStopsParsingForEveryLayer(t *testing.T) {
	r := newLyingRegistry(t)
	layer := plainTar(t, &tar.Header{Name: "f", Mode: 0644})
	var blobs [][]byte
	for range 400 {
		blobs = append(blobs, layer)
	}
	r.imageOf(ocispec.MediaTypeImageLayer, blobs, blobs)
	m := r.content["manifests/v1"]
	m.body = append([]byte(`{"layers":[`+strings.Repeat("{},", 700_000)+`{}],`), m.body[1:]...)
	r.content["manifests/v1"] = m
	out := t.TempDir()
	// How long one parse takes differs a lot between machines, and with -race.
	start := time.Now()
	if _, err := v1.ParseManifest(bytes.NewReader(m.body)); err != nil {
		t.Fatal(err)
	}
	parse := time.Since(start)
	start = time.Now()
	err := runCLI("-p", "--timeout", "2s", "-o", out, r.addr+"/a:v1")
	if took := time.Since(start) - 2*time.Second; took > 40*parse {
		t.Errorf("went on for %v after --timeout, one parse takes %v", took, parse)
	}
	t.Logf("stopped %v after the timeout, one parse takes %v", time.Since(start)-2*time.Second, parse)
	assertNoImage(t, out, err)
}

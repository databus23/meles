package scan

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/movray/meles/internal/engine"
	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// noise returns n incompressible bytes, the same for the same seed.
func noise(seed uint64, n int) string {
	b := make([]byte, n)
	r := rand.New(rand.NewChaCha8([32]byte{byte(seed)}))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return string(b)
}

func squashfsImage(t *testing.T, files map[string]string) string {
	t.Helper()
	b, err := testimage.Squashfs(files)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// skippedEntries lists skipped entries as "path signature".
func skippedEntries(r *Report) []string {
	var out []string
	for _, sk := range r.Skipped() {
		out = append(out, sk.Path+" "+sk.Signature)
	}
	sort.Strings(out)
	return out
}

func TestScanSquashfs(t *testing.T) {
	eicar := testimage.EICAR()
	rootfs := squashfsImage(t, map[string]string{
		"/etc/eicar.com":      eicar,
		"/etc/hello.txt":      "hello\n",
		"/usr/lib/big.bin":    noise(1, bufferLimit+1000) + eicar, // streamed by a worker
		"/usr/share/deep/x/y": eicar,
	})
	nested := squashfsImage(t, map[string]string{"/inner.sqsh": squashfsImage(t, map[string]string{"/eicar.com": eicar})})
	// Over the maximum file size of 64K as a whole, every file in it below.
	many := map[string]string{}
	for i := range 20 {
		many[fmt.Sprintf("/f/%02d", i)] = noise(uint64(i), 10<<10)
	}
	many["/f/eicar.com"] = eicar
	manyImage := squashfsImage(t, many)
	broken := "hsqs" + strings.Repeat("\x00", 200) + eicar

	build := func(layers ...testimage.Layer) any {
		img, err := testimage.Build(layers)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	artifact, err := testimage.BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/vnd.example.squashfs", Content: []byte(rootfs)}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{
		"rootfs":   build(testimage.Layer{Files: map[string]string{"/vm/rootfs.sqsh": rootfs}}),
		"deleted":  build(testimage.Layer{Files: map[string]string{"/vm/rootfs.sqsh": rootfs}}, testimage.Layer{Files: map[string]string{"/vm/.wh.rootfs.sqsh": ""}}),
		"nested":   build(testimage.Layer{Files: map[string]string{"/vm/outer.sqsh": nested}}),
		"many":     build(testimage.Layer{Files: map[string]string{"/vm/many.sqsh": manyImage}}),
		"broken":   build(testimage.Layer{Files: map[string]string{"/vm/broken.sqsh": broken}}),
		"artifact": artifact,
	})
	inRootfs := []string{
		"/vm/rootfs.sqsh!/etc/eicar.com present",
		"/vm/rootfs.sqsh!/usr/lib/big.bin present",
		"/vm/rootfs.sqsh!/usr/share/deep/x/y present",
	}

	tests := []struct {
		name         string
		ref          string
		spoolSize    int64 // 0: no spool
		maxFileSize  int64
		wantFindings []string
		wantSkipped  []string
		wantFiles    int
	}{
		{"files of the image", "rootfs", 64 << 20, 0, inRootfs, nil, 6},
		{"deleted with the image", "deleted", 64 << 20, 0, []string{
			"/vm/rootfs.sqsh!/etc/eicar.com deleted",
			"/vm/rootfs.sqsh!/usr/lib/big.bin deleted",
			"/vm/rootfs.sqsh!/usr/share/deep/x/y deleted",
		}, nil, 6},
		{"a squashfs layer", "artifact", 64 << 20, 0, []string{
			"/(layer content)!/etc/eicar.com present",
			"/(layer content)!/usr/lib/big.bin present",
			"/(layer content)!/usr/share/deep/x/y present",
		}, nil, 6},
		// One level only: an image in the image is scanned as a whole and
		// reported as skipped. The small EICAR file in it is stored
		// uncompressed, so the raw bytes match.
		{"nested image", "nested", 64 << 20, 0, []string{"/vm/outer.sqsh!/inner.sqsh present"}, []string{"/vm/outer.sqsh!/inner.sqsh " + extract.SigFilesystemImage}, 3},
		// Larger than the maximum file size as a whole, but its files are
		// not: it is unpacked and complete.
		{"image over the maximum file size", "many", 64 << 20, 64 << 10, []string{"/vm/many.sqsh!/f/eicar.com present"}, nil, 23},
		// Not unpacked without a spool or when it does not fit: skipped,
		// never clean. Without a spool the raw bytes are scanned as before.
		{"no spool", "rootfs", 0, 0, []string{"/vm/rootfs.sqsh present"}, []string{"/vm/rootfs.sqsh " + extract.SigFilesystemImage}, 2},
		{"spool too small", "rootfs", 64 << 10, 0, nil, []string{"/vm/rootfs.sqsh " + SigMaxSpoolSize}, 2},
		// A broken image is scanned as a whole and reported as skipped.
		{"broken image", "broken", 64 << 20, 0, []string{"/vm/broken.sqsh present"}, []string{"/vm/broken.sqsh " + extract.SigFilesystemImage}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = cmpOr(tt.maxFileSize, 16<<20)
			dir := t.TempDir()
			if tt.spoolSize > 0 {
				s.Spool = spool.New(dir, tt.spoolSize)
			}
			rep, err := s.Scan(context.Background(), reg.Ref(tt.ref), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.wantFindings) {
				t.Errorf("findings = %v, want %v", got, tt.wantFindings)
			}
			if got := skippedEntries(rep); fmt.Sprint(got) != fmt.Sprint(tt.wantSkipped) || rep.Complete != (len(got) == 0) {
				t.Errorf("skipped = %v, complete = %v, want %v", got, rep.Complete, tt.wantSkipped)
			}
			if rep.Platforms[0].Files != tt.wantFiles {
				t.Errorf("files = %d, want %d", rep.Platforms[0].Files, tt.wantFiles)
			}
			for _, f := range rep.Findings() {
				if f.SHA256 == "" {
					t.Errorf("finding %s without sha256", f.Path)
				}
			}
			if s.Spool != nil && s.Spool.Used() != 0 {
				t.Errorf("spool still holds %d bytes", s.Spool.Used())
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("files left in the spool directory: %v", left)
			}
		})
	}
}

// An image that did not fit is not cached: it is unpacked once there is
// room.
func TestScanSquashfsSpoolFullNotCached(t *testing.T) {
	rootfs := squashfsImage(t, map[string]string{"/etc/eicar.com": testimage.EICAR()})
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/rootfs.sqsh": rootfs}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"rootfs": img})
	s := newScanner(&fake.Engine{}, NewCache(10))
	s.Spool = spool.New(t.TempDir(), 1<<10)
	if _, err := s.Scan(context.Background(), reg.Ref("rootfs"), source.PlatformFilter{}, nil); err != nil {
		t.Fatal(err)
	}
	s.Spool = spool.New(t.TempDir(), 64<<20)
	rep, err := s.Scan(context.Background(), reg.Ref("rootfs"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := findings(rep); fmt.Sprint(got) != "[/vm/rootfs.sqsh!/etc/eicar.com present]" || !rep.Complete {
		t.Errorf("findings = %v, complete = %v", got, rep.Complete)
	}
}

func cmpOr(a, b int64) int64 {
	if a != 0 {
		return a
	}
	return b
}

// A broken image never crashes the scan or leaves spool files behind,
// whatever the squashfs library makes of it.
func FuzzUnpack(f *testing.F) {
	for _, files := range []map[string]string{
		{"/etc/eicar.com": testimage.EICAR(), "/a/b": "hello"},
		{"/big": noise(2, 10000)},
	} {
		b, err := testimage.Squashfs(files)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("hsqs"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := newScanner(&fake.Engine{}, nil)
		s.Limits = extract.Limits{MaxFileSize: 1 << 20, MaxLayerSize: 64 << 20, MaxFiles: 1000}
		s.Spool = spool.New(t.TempDir(), 16<<20)
		res := &layerResult{}
		jobs := make(chan scanJob)
		done := make(chan struct{})
		go func() {
			defer close(done)
			var sess engine.Session
			for j := range jobs {
				err := s.scanFile(context.Background(), &sess, j)
				if j.done != nil {
					j.done <- err
				}
			}
		}()
		err := s.unpack(context.Background(), res, jobs, "/x.sqsh", bytes.NewReader(b))
		close(jobs)
		<-done
		if err != nil {
			t.Fatalf("unpack returned %v; a broken image must be reported as skipped", err)
		}
		if s.Spool.Used() != 0 {
			t.Fatalf("spool holds %d bytes", s.Spool.Used())
		}
	})
}

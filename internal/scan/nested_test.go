package scan

import (
	"context"
	"fmt"
	"testing"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// An image in an unpacked image is unpacked too, such as the root
// filesystem image in an initramfs, but no deeper. The limits count over
// all of them.
func TestScanNestedImages(t *testing.T) {
	eicar := testimage.EICAR()
	root := squashfsImage(t, map[string]string{"/etc/eicar.com": eicar, "/etc/hello": "hello\n"})
	initrd := string(testimage.Cpio(map[string]string{"/root.img": root}))
	// Images in an initramfs that are scanned raw: a squashfs image that
	// cannot be read and a disk with a raw partition.
	disk, err := testimage.Disk("mbr", []testimage.Partition{{Raw: "boot loader " + eicar, Size: 64 << 10}})
	if err != nil {
		t.Fatal(err)
	}
	rawInitrd := string(testimage.Cpio(map[string]string{
		"/root.img": "hsqs" + string(make([]byte, 100)) + eicar,
		"/disk.img": string(disk),
	}))
	threeLevels := squashfsImage(t, map[string]string{
		"/mid.sqsh": squashfsImage(t, map[string]string{
			"/inner.sqsh": squashfsImage(t, map[string]string{"/eicar.com": eicar}),
		}),
	})
	// A static library in the root filesystem image of an initramfs, as in
	// a Garden Linux USI image: three levels.
	usiInitrd := string(testimage.Cpio(map[string]string{
		"/root.img": squashfsImage(t, map[string]string{"/usr/lib/libx.a": arOf("x.o", eicar)}),
	}))
	// 2 entries in the outer image and 4 in the inner one.
	manyEntries := squashfsImage(t, map[string]string{
		"/a.sqsh": squashfsImage(t, map[string]string{"/f1": "1", "/f2": "2", "/f3": "3"}),
	})
	// 100K of files in the outer image and as many in the inner one.
	manyBytes := squashfsImage(t, map[string]string{
		"/a.sqsh": squashfsImage(t, map[string]string{"/f": noise(3, 100<<10)}),
	})

	build := func(layers ...testimage.Layer) any {
		img, err := testimage.Build(layers)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	artifact, err := testimage.BuildArtifact("application/vnd.unknown.config.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/io.gardenlinux.initrd", Content: []byte(initrd)}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{
		"initrd":      build(testimage.Layer{Files: map[string]string{"/boot/initrd.img": initrd}}),
		"deleted":     build(testimage.Layer{Files: map[string]string{"/boot/initrd.img": initrd}}, testimage.Layer{Files: map[string]string{"/boot/.wh.initrd.img": ""}}),
		"deleted-raw": build(testimage.Layer{Files: map[string]string{"/boot/initrd.img": rawInitrd}}, testimage.Layer{Files: map[string]string{"/boot/.wh.initrd.img": ""}}),
		"artifact":    artifact,
		"three":       build(testimage.Layer{Files: map[string]string{"/vm/outer.sqsh": threeLevels}}),
		"entries":     build(testimage.Layer{Files: map[string]string{"/vm/outer.sqsh": manyEntries}}),
		"bytes":       build(testimage.Layer{Files: map[string]string{"/vm/outer.sqsh": manyBytes}}),
		"usi":         build(testimage.Layer{Files: map[string]string{"/boot/initrd.img": usiInitrd}}),
	})

	tests := []struct {
		name         string
		ref          string
		maxDepth     int // 0: the default
		maxFiles     int
		maxLayerSize int64
		wantFindings []string
		wantSkipped  []string
		wantFiles    int
	}{
		{"image in an initramfs", "initrd", 0, 0, 0, []string{"/boot/initrd.img!/root.img!/etc/eicar.com present"}, nil, 5},
		{"image in an initramfs layer", "artifact", 0, 0, 0, []string{"/(layer content)!/root.img!/etc/eicar.com present"}, nil, 5},
		// The files share the status of the file of the layer.
		{"deleted with the initramfs", "deleted", 0, 0, 0, []string{"/boot/initrd.img!/root.img!/etc/eicar.com deleted"}, nil, 5},
		// So do the parts of the inner images that are scanned raw.
		{"raw parts deleted with the initramfs", "deleted-raw", 0, 0, 0,
			[]string{"/boot/initrd.img!/disk.img!p1 deleted", "/boot/initrd.img!/root.img deleted"},
			[]string{"/boot/initrd.img!/root.img " + extract.SigFilesystemImage}, 6},
		// Two levels only: the image in the inner image is scanned as a
		// whole and reported as skipped. The small EICAR file in it is
		// stored uncompressed, so the raw bytes match.
		{"three levels", "three", 0, 0, 0,
			[]string{"/vm/outer.sqsh!/mid.sqsh!/inner.sqsh present"},
			[]string{"/vm/outer.sqsh!/mid.sqsh!/inner.sqsh " + extract.SigFilesystemImage}, 4},
		// With a deeper limit the innermost image is unpacked too.
		{"three levels at depth 3", "three", 3, 0, 0,
			[]string{"/vm/outer.sqsh!/mid.sqsh!/inner.sqsh!/eicar.com present"}, nil, 5},
		// The static library is scanned as a whole at depth 2, member by
		// member at depth 3.
		{"archive in an image in an initramfs", "usi", 0, 0, 0,
			[]string{"/boot/initrd.img!/root.img!/usr/lib/libx.a present"},
			[]string{"/boot/initrd.img!/root.img!/usr/lib/libx.a " + extract.SigArchive}, 4},
		{"archive in an image in an initramfs at depth 3", "usi", 3, 0, 0,
			[]string{"/boot/initrd.img!/root.img!/usr/lib/libx.a present", "/boot/initrd.img!/root.img!/usr/lib/libx.a!/x.o present"}, nil, 5},
		// Each image alone is within the limit, both together are not.
		{"entries counted over both images", "entries", 0, 4, 0, nil,
			[]string{"/vm/outer.sqsh!/a.sqsh " + extract.SigFilesystemImage}, 4},
		{"bytes counted over both images", "bytes", 0, 0, 150 << 10, nil,
			[]string{"/vm/outer.sqsh!/a.sqsh " + extract.SigFilesystemImage}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = 16 << 20
			s.MaxUnpackDepth = tt.maxDepth
			s.Limits.MaxFiles = tt.maxFiles
			s.Limits.MaxLayerSize = tt.maxLayerSize
			s.Spool = spool.New(t.TempDir(), 64<<20)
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
			if s.Spool.Used() != 0 {
				t.Errorf("spool still holds %d bytes", s.Spool.Used())
			}
		})
	}
}

// The unpack depth is part of the cache key: a layer scanned with a lower
// limit is scanned again with a higher one.
func TestScanNestedImagesCacheByDepth(t *testing.T) {
	threeLevels := squashfsImage(t, map[string]string{
		"/mid.sqsh": squashfsImage(t, map[string]string{
			"/inner.sqsh": squashfsImage(t, map[string]string{"/hello": "hello\n"}),
		}),
	})
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/outer.sqsh": threeLevels}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"three": img})

	s := newScanner(&fake.Engine{}, NewCache(10))
	s.Spool = spool.New(t.TempDir(), 64<<20)
	for _, tt := range []struct {
		maxDepth     int
		wantComplete bool
		wantCached   bool
	}{
		{2, false, false},
		{2, false, true},
		{3, true, false},
		{3, true, true},
	} {
		s.MaxUnpackDepth = tt.maxDepth
		rep, err := s.Scan(context.Background(), reg.Ref("three"), source.PlatformFilter{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Complete != tt.wantComplete || rep.Platforms[0].Layers[0].Cached != tt.wantCached {
			t.Errorf("depth %d: complete = %v, cached = %v, want %v, %v",
				tt.maxDepth, rep.Complete, rep.Platforms[0].Layers[0].Cached, tt.wantComplete, tt.wantCached)
		}
	}
}

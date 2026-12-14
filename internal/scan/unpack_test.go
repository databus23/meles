package scan

import (
	"bytes"
	"context"
	"encoding/binary"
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
		// An image in the image is unpacked too (TestScanNestedImages).
		{"nested image", "nested", 64 << 20, 0, []string{"/vm/outer.sqsh!/inner.sqsh!/eicar.com present"}, nil, 4},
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
	erofsImage, err := testimage.EROFS()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(erofsImage)
	// Without the superblock checksum, which covers the inodes in its
	// block, so that mutations there reach the inode parser.
	unchecked := bytes.Clone(erofsImage)
	unchecked[1024+8] &^= 0x01
	f.Add(unchecked)
	// A small MBR disk: partition 1 at 32K (raw), partition 2 at 48K
	// claiming an ext4 superblock; the fuzzer moves offsets and sizes.
	mbr := make([]byte, 64<<10)
	for i, e := range [][3]uint32{{0x83, 64, 32}, {0x83, 96, 32}} {
		o := 446 + 16*i
		mbr[o+4] = byte(e[0])
		binary.LittleEndian.PutUint32(mbr[o+8:], e[1])
		binary.LittleEndian.PutUint32(mbr[o+12:], e[2])
	}
	mbr[510], mbr[511] = 0x55, 0xaa
	copy(mbr[32<<10:], testimage.EICAR())
	binary.LittleEndian.PutUint16(mbr[48<<10+1024+56:], 0xef53)
	f.Add(mbr)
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
		format := extract.DetectImage(b[:min(len(b), extract.DetectPeek)])
		if !s.unpackable(format) {
			format = "squashfs"
		}
		err := s.unpack(context.Background(), res, jobs, nil, "/x.img", format, bytes.NewReader(b))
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

func TestScanDiskImages(t *testing.T) {
	eicar := testimage.EICAR()
	files := map[string]string{"/etc/eicar.com": eicar, "/etc/hello.txt": "hello\n", "/usr/lib/big.bin": noise(3, bufferLimit+1000) + eicar}
	ext4Img, err := testimage.Ext4(files, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	fatImg, err := testimage.FAT32(map[string]string{"/EFI/BOOT/eicar.com": eicar, "/EFI/BOOT/grub.cfg": "set timeout=0\n"}, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	// p1: ext4, p2: raw bytes (as a boot loader partition), p3: a format
	// meles recognises but does not unpack, after a free MiB that hides
	// EICAR at gapOff.
	parts := []testimage.Partition{
		{FS: "ext4", Files: files, Size: 16 << 20},
		{Raw: "boot loader " + eicar, Size: 1 << 20},
		{Raw: "XFSB" + strings.Repeat("\x00", 100), Size: 1 << 20, Gap: 1 << 20},
	}
	const gapOff = (1+16+1)<<20 + 4096
	hide := func(b []byte) []byte {
		copy(b[gapOff:], eicar)
		return b
	}
	gptImg, err := testimage.Disk("gpt", parts)
	if err != nil {
		t.Fatal(err)
	}
	mbrImg, err := testimage.Disk("mbr", parts)
	if err != nil {
		t.Fatal(err)
	}
	gptImg, mbrImg = hide(gptImg), hide(mbrImg)
	layer := func(p string, b []byte) any {
		img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{p: string(b)}}})
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	artifact, err := testimage.BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/vnd.example.disk", Content: gptImg}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{
		"ext4":     layer("/vm/root.ext4", ext4Img),
		"fat":      layer("/vm/esp.img", fatImg),
		"gpt":      layer("/vm/disk.img", gptImg),
		"mbr":      layer("/vm/disk.img", mbrImg),
		"artifact": artifact,
	})
	// p1's files, p2 as a whole; p3 scanned as a whole, but skipped. The
	// boot area before p1 and the gap before p3 are scanned too and count
	// as files; so does the end of a GPT disk with its backup table, while
	// the end of the MBR disk is zero and not scanned.
	disk := func(p string) ([]string, []string) {
		return []string{p + "!/(gap at " + fmt.Sprint(gapOff) + ") present", p + "!p1/etc/eicar.com present", p + "!p1/usr/lib/big.bin present", p + "!p2 present"},
			[]string{p + "!p3 " + extract.SigFilesystemImage}
	}
	gptF, gptS := disk("/vm/disk.img")
	artF, artS := disk(extract.BlobPath)

	tests := []struct {
		ref          string
		wantFindings []string
		wantSkipped  []string
		wantFiles    int // with the config and the image itself
	}{
		{"ext4", []string{"/vm/root.ext4!/etc/eicar.com present", "/vm/root.ext4!/usr/lib/big.bin present"}, nil, 5},
		{"fat", []string{"/vm/esp.img!/EFI/BOOT/eicar.com present"}, nil, 4},
		{"gpt", gptF, gptS, 10},
		{"mbr", gptF, gptS, 9},
		{"artifact", artF, artS, 10},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, nil)
			s.Limits.MaxFileSize = 64 << 20
			dir := t.TempDir()
			s.Spool = spool.New(dir, 256<<20)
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

// TestScanDiskZeroGaps checks that free space larger than the maximum file
// size, zero as after alignment, neither costs a scan nor makes the report
// incomplete, while a gap that is not zero is scanned from its first to its
// last byte that is not zero.
func TestScanDiskZeroGaps(t *testing.T) {
	eicar := testimage.EICAR()
	b, err := testimage.Disk("mbr", []testimage.Partition{{Raw: "boot loader", Size: 64 << 10, Gap: 4 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	clean := append([]byte(nil), b...)
	// In the tail after the partition, far from its start.
	off := (1+4)<<20 + 64<<10 + 512<<10
	copy(b[off:], eicar)
	img := func(b []byte) any {
		i, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/disk.img": string(b)}}})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	reg := serve(t, map[string]any{"clean": img(clean), "hidden": img(b)})
	for _, tt := range []struct {
		ref      string
		findings []string
		files    int // config, image, boot area (the MBR), p1, gap
	}{
		{"clean", nil, 4},
		{"hidden", []string{fmt.Sprintf("/vm/disk.img!/(gap at %d) present", off)}, 5},
	} {
		t.Run(tt.ref, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, nil)
			s.Limits.MaxFileSize = 256 << 10
			s.Spool = spool.New(t.TempDir(), 64<<20)
			rep, err := s.Scan(context.Background(), reg.Ref(tt.ref), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.findings) {
				t.Errorf("findings = %v, want %v", got, tt.findings)
			}
			if got := skippedEntries(rep); len(got) != 0 || !rep.Complete {
				t.Errorf("skipped = %v, complete = %v, want none", got, rep.Complete)
			}
			if rep.Platforms[0].Files != tt.files {
				t.Errorf("files = %d, want %d", rep.Platforms[0].Files, tt.files)
			}
		})
	}
}

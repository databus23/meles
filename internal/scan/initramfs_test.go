package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

func xzCompress(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// An initramfs with an early cpio before the compressed main archive, as
// built by dracut and mkinitramfs, is unpacked: clamd alone does not look
// into the main archive, and EICAR in it went unnoticed.
func TestScanInitramfs(t *testing.T) {
	eicar := testimage.EICAR()
	early := testimage.Cpio(map[string]string{"/kernel/x86/microcode/GenuineIntel.bin": noise(2, 1000)})
	main := testimage.Cpio(map[string]string{
		"/usr/bin/eicar.com": eicar,
		// Streamed by a worker. Compressible, so that xz stores no chunk
		// of it uncompressed.
		"/usr/lib/big.bin": strings.Repeat("a large file ", bufferLimit/13+100) + eicar,
		"/etc/hello":       "hello\n",
	})
	compressed := xzCompress(t, main)
	if bytes.Contains(compressed, []byte(eicar)) {
		t.Fatal("EICAR is readable in the compressed main archive: the test would not show what clamd misses")
	}
	initrd := string(early) + string(compressed)
	// Data the walker cannot read after the early cpio: the whole is
	// scanned and reported as skipped.
	broken := string(early) + "not an archive " + eicar

	build := func(files map[string]string) any {
		img, err := testimage.Build([]testimage.Layer{{Files: files}})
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
	// Cut off in big.bin, the last file, which a worker streams.
	cut := string(early) + string(compressed[:len(compressed)*9/10])
	// Small, but over the maximum layer size once decompressed.
	bomb := string(early) + string(xzCompress(t, append(testimage.Cpio(nil), make([]byte, 32<<20)...)))
	reg := serve(t, map[string]any{
		"initrd":   build(map[string]string{"/boot/initrd.img": initrd}),
		"cut":      build(map[string]string{"/boot/initrd.img": cut}),
		"bomb":     build(map[string]string{"/boot/initrd.img": bomb}),
		"plain":    build(map[string]string{"/boot/plain.cpio": string(testimage.Cpio(map[string]string{"/eicar.com": eicar}))}),
		"broken":   build(map[string]string{"/boot/initrd.img": broken}),
		"artifact": artifact,
	})

	tests := []struct {
		name         string
		ref          string
		spoolSize    int64 // 0: no spool
		maxFileSize  int64
		maxFiles     int
		maxLayerSize int64
		wantFindings []string
		wantSkipped  []string
		wantFiles    int
	}{
		{"initramfs in an image", "initrd", 64 << 20, 0, 0, 0, []string{
			"/boot/initrd.img!/usr/bin/eicar.com present",
			"/boot/initrd.img!/usr/lib/big.bin present",
		}, nil, 6},
		{"initramfs layer", "artifact", 64 << 20, 0, 0, 0, []string{
			"/(layer content)!/usr/bin/eicar.com present",
			"/(layer content)!/usr/lib/big.bin present",
		}, nil, 6},
		{"one cpio archive", "plain", 64 << 20, 0, 0, 0, []string{"/boot/plain.cpio!/eicar.com present"}, nil, 3},
		// The limits apply to the files in it.
		{"file over the maximum file size", "initrd", 64 << 20, 64 << 10, 0, 0,
			[]string{"/boot/initrd.img!/usr/bin/eicar.com present"},
			[]string{"/boot/initrd.img!/usr/lib/big.bin " + extract.SigMaxFileSize}, 5},
		{"more entries than allowed", "initrd", 64 << 20, 0, 3, 0, nil,
			[]string{"/boot/initrd.img " + extract.SigFilesystemImage}, 2},
		// Counted while decompressed, also zero padding that holds no file.
		{"over the maximum layer size decompressed", "bomb", 64 << 20, 0, 0, 16 << 20, nil,
			[]string{"/boot/initrd.img " + extract.SigFilesystemImage}, 3},
		// Not unpacked without a spool: skipped, never clean.
		{"no spool", "initrd", 0, 0, 0, 0, nil, []string{"/boot/initrd.img " + extract.SigFilesystemImage}, 2},
		{"data the walker cannot read", "broken", 64 << 20, 0, 0, 0,
			[]string{"/boot/initrd.img present"},
			[]string{"/boot/initrd.img " + extract.SigFilesystemImage}, 3},
		{"cut off in a streamed file", "cut", 64 << 20, 0, 0, 0,
			[]string{"/boot/initrd.img!/usr/bin/eicar.com present"},
			[]string{"/boot/initrd.img " + extract.SigFilesystemImage}, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = cmpOr(tt.maxFileSize, 16<<20)
			s.Limits.MaxFiles = tt.maxFiles
			s.Limits.MaxLayerSize = tt.maxLayerSize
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
			if s.Spool != nil && s.Spool.Used() != 0 {
				t.Errorf("spool still holds %d bytes", s.Spool.Used())
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("files left in the spool directory: %v", left)
			}
		})
	}
}

// An error of the engine while the files of an initramfs are scanned
// fails the scan: it is no error of the image, which would only be
// reported as skipped.
func TestScanInitramfsEngineError(t *testing.T) {
	initrd := testimage.Cpio(map[string]string{"/usr/bin/tool": "binary"})
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/boot/initrd.img": string(initrd)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"initrd": img})
	down := errors.New("engine down")
	s := newScanner(&fake.Engine{Err: down}, nil)
	s.Spool = spool.New(t.TempDir(), 64<<20)
	if _, err := s.Scan(context.Background(), reg.Ref("initrd"), source.PlatformFilter{}, nil); !errors.Is(err, down) {
		t.Errorf("err = %v, want the engine's error", err)
	}
}

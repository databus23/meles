package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz/lzma"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// tarOf is a tar archive of files, in the order given (name, content, ...).
func tarOf(t *testing.T, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(files); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: files[i], Mode: 0o644, Size: int64(len(files[i+1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(files[i+1]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zstdOf(t *testing.T, b []byte) []byte {
	t.Helper()
	e, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	return e.EncodeAll(b, nil)
}

func lz4Of(t *testing.T, b []byte, legacy bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := lz4.NewWriter(&buf)
	if err := w.Apply(lz4.LegacyOption(legacy)); err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func lzmaOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := lzma.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Files compressed with zstd, lz4 or lzma, which clamd does not read, are
// decompressed: a tar archive in them file by file, anything else as one
// file. EICAR in them went unnoticed before.
func TestScanCompressed(t *testing.T) {
	eicar := testimage.EICAR()
	// Streamed by a worker; compressible, so that no compressor stores
	// EICAR readable.
	big := strings.Repeat("a large file ", bufferLimit/13+100) + eicar
	archive := tarOf(t, "usr/bin/eicar.com", eicar, "usr/lib/big.bin", big, "etc/hello", "hello\n")
	tarZst := zstdOf(t, archive)
	// lz4 has no entropy coding and stores the first occurrence of any data
	// readable; the paths of the findings show that it was decompressed.
	for name, c := range map[string][]byte{"zstd": tarZst, "lzma": lzmaOf(t, archive)} {
		if bytes.Contains(c, []byte(eicar)) {
			t.Fatalf("EICAR is readable in the %s data: the test would not show what clamd misses", name)
		}
	}
	text := strings.Repeat("some text ", 1000) + eicar
	// zstd in a tar in zstd in a tar in zstd: the third level is too deep.
	nested := zstdOf(t, tarOf(t, "level2.tar.zst", string(zstdOf(t, tarOf(t, "eicar.com", eicar, "level3.zst", string(zstdOf(t, []byte(text))))))))
	zeros := zstdOf(t, make([]byte, 32<<20))

	build := func(layers ...map[string]string) any {
		var ls []testimage.Layer
		for _, f := range layers {
			ls = append(ls, testimage.Layer{Files: f})
		}
		img, err := testimage.Build(ls)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	reg := serve(t, map[string]any{
		"zst":     build(map[string]string{"/opt/pkg.tar.zst": string(tarZst)}),
		"lz4":     build(map[string]string{"/opt/pkg.tar.lz4": string(lz4Of(t, archive, true))}),
		"lzma":    build(map[string]string{"/opt/pkg.tar.lzma": string(lzmaOf(t, archive))}),
		"text":    build(map[string]string{"/doc/notes.txt.zst": string(zstdOf(t, []byte(text))), "/doc/notes.lz4": string(lz4Of(t, []byte(text), false))}),
		"cut":     build(map[string]string{"/opt/pkg.tar.zst": string(tarZst[:len(tarZst)*9/10])}),
		"nested":  build(map[string]string{"/opt/level1.tar.zst": string(nested)}),
		"zeros":   build(map[string]string{"/opt/zeros.zst": string(zeros)}),
		"deleted": build(map[string]string{"/opt/pkg.tar.zst": string(tarZst)}, map[string]string{"/opt/.wh.pkg.tar.zst": ""}),
	})

	tests := []struct {
		name         string
		ref          string
		maxDepth     int   // 0: the default
		spoolSize    int64 // 0: no spool, unpacking off
		maxFileSize  int64
		maxLayerSize int64
		wantFindings []string
		wantSkipped  []string
	}{
		{"tar in zstd", "zst", 0, 64 << 20, 0, 0, []string{
			"/opt/pkg.tar.zst!/usr/bin/eicar.com present",
			"/opt/pkg.tar.zst!/usr/lib/big.bin present",
		}, nil},
		{"tar in legacy lz4", "lz4", 0, 64 << 20, 0, 0, []string{
			"/opt/pkg.tar.lz4!/usr/bin/eicar.com present",
			"/opt/pkg.tar.lz4!/usr/lib/big.bin present",
		}, nil},
		{"tar in lzma", "lzma", 0, 64 << 20, 0, 0, []string{
			"/opt/pkg.tar.lzma!/usr/bin/eicar.com present",
			"/opt/pkg.tar.lzma!/usr/lib/big.bin present",
		}, nil},
		{"one file", "text", 0, 64 << 20, 0, 0, []string{"/doc/notes.lz4! present", "/doc/notes.txt.zst! present"}, nil},
		{"deleted by a later layer", "deleted", 0, 64 << 20, 0, 0, []string{
			"/opt/pkg.tar.zst!/usr/bin/eicar.com deleted",
			"/opt/pkg.tar.zst!/usr/lib/big.bin deleted",
		}, nil},
		// The limits apply to the files in it.
		{"file in it over the maximum file size", "zst", 0, 64 << 20, 64 << 10, 0,
			[]string{"/opt/pkg.tar.zst!/usr/bin/eicar.com present"},
			[]string{"/opt/pkg.tar.zst!/usr/lib/big.bin " + extract.SigMaxFileSize}},
		{"one file over the maximum file size", "text", 0, 64 << 20, 4 << 10, 0, nil,
			[]string{"/doc/notes.lz4! " + extract.SigMaxFileSize, "/doc/notes.txt.zst! " + extract.SigMaxFileSize}},
		// The compressed file itself is larger than the maximum file size:
		// it is unpacked anyway, as its files may each be small enough.
		{"compressed file over the maximum file size", "zst", 0, 64 << 20, 1 << 10, 0,
			[]string{"/opt/pkg.tar.zst!/usr/bin/eicar.com present"},
			[]string{"/opt/pkg.tar.zst!/usr/lib/big.bin " + extract.SigMaxFileSize}},
		{"over the maximum layer size decompressed", "zeros", 0, 64 << 20, 0, 16 << 20, nil,
			[]string{"/opt/zeros.zst " + extract.SigCompression}},
		// What was queued before the end is scanned; the rest is skipped.
		{"cut off", "cut", 0, 64 << 20, 0, 0,
			[]string{"/opt/pkg.tar.zst!/usr/bin/eicar.com present"},
			[]string{"/opt/pkg.tar.zst " + extract.SigCompression}},
		{"too deep", "nested", 0, 64 << 20, 0, 0,
			// The file too deep is scanned as a whole, where the fake
			// engine finds the EICAR string zstd left readable.
			[]string{"/opt/level1.tar.zst!/level2.tar.zst!/eicar.com present", "/opt/level1.tar.zst!/level2.tar.zst!/level3.zst present"},
			[]string{"/opt/level1.tar.zst!/level2.tar.zst!/level3.zst " + extract.SigCompression}},
		// With a deeper limit the third level is decompressed too.
		{"too deep for the default, not for depth 3", "nested", 3, 64 << 20, 0, 0,
			[]string{"/opt/level1.tar.zst!/level2.tar.zst!/eicar.com present", "/opt/level1.tar.zst!/level2.tar.zst!/level3.zst! present"}, nil},
		// Not unpacked without a spool: skipped, never clean.
		{"unpacking off", "zst", 0, 0, 0, 0, nil, []string{"/opt/pkg.tar.zst " + extract.SigCompression}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.MaxUnpackDepth = tt.maxDepth
			s.Limits.MaxFileSize = cmpOr(tt.maxFileSize, 16<<20)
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
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("files left in the spool directory: %v", left)
			}
		})
	}
}

// An error of the engine while the content of a compressed file is
// scanned fails the scan: it is no error of the file.
func TestScanCompressedEngineError(t *testing.T) {
	for name, content := range map[string]string{
		"tar":      string(zstdOf(t, tarOf(t, "usr/bin/tool", "binary"))),
		"one file": string(zstdOf(t, []byte("some text"))),
	} {
		t.Run(name, func(t *testing.T) {
			img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/opt/x.zst": content}}})
			if err != nil {
				t.Fatal(err)
			}
			reg := serve(t, map[string]any{"img": img})
			down := errors.New("engine down")
			s := newScanner(&fake.Engine{Err: down}, nil)
			s.Spool = spool.New(t.TempDir(), 64<<20)
			if _, err := s.Scan(context.Background(), reg.Ref("img"), source.PlatformFilter{}, nil); !errors.Is(err, down) {
				t.Errorf("err = %v, want the engine's error", err)
			}
		})
	}
}

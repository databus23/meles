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

// The files of an EROFS image are scanned one by one, LZ4-compressed ones
// included, whether the image is a file in a layer or a layer itself.
func TestScanEROFS(t *testing.T) {
	rootfs, err := testimage.EROFS()
	if err != nil {
		t.Fatal(err)
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/rootfs.erofs": string(rootfs)}}})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := testimage.BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/vnd.example.erofs", Content: rootfs}})
	if err != nil {
		t.Fatal(err)
	}
	// The magic of a superblock with nothing valid after it.
	broken := make([]byte, 8192)
	copy(broken[1024:], "\xe2\xe1\xf5\xe0")
	copy(broken[4096:], testimage.EICAR())
	brokenImg, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/broken.erofs": string(broken)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"rootfs": img, "artifact": artifact, "broken": brokenImg})

	tests := []struct {
		name         string
		ref          string
		wantFindings []string
		wantSkipped  []string
		wantFiles    int
	}{
		{"files of the image", "rootfs", []string{
			"/vm/rootfs.erofs!/etc/eicar.com present",
			"/vm/rootfs.erofs!/usr/lib/big.bin present",
		}, nil, 5},
		{"an EROFS layer", "artifact", []string{
			"/(layer content)!/etc/eicar.com present",
			"/(layer content)!/usr/lib/big.bin present",
		}, nil, 5},
		// A broken image is scanned as a whole and reported as skipped.
		{"broken image", "broken", []string{"/vm/broken.erofs present"}, []string{"/vm/broken.erofs " + extract.SigFilesystemImage}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = 16 << 20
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

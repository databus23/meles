package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/testimage"
)

// ext4Image is the start of an ext4 filesystem image, enough for
// extract.DetectImage, padded to size bytes.
func ext4Image(size int) string {
	b := make([]byte, max(size, extract.DetectPeek))
	le := binary.LittleEndian
	le.PutUint32(b[1024:], 4096)
	le.PutUint32(b[1028:], 16384)
	le.PutUint16(b[1024+56:], 0xef53)
	le.PutUint32(b[1024+76:], 1)
	le.PutUint32(b[1024+96:], 0x40)
	return string(b)
}

// A filesystem image is scanned as a whole and reported as skipped: clamd
// does not see the files in it. Other files are scanned as before.
func TestScanFilesystemImages(t *testing.T) {
	small := ext4Image(0)
	big := ext4Image(bufferLimit + 1) // streamed
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{
		"/vm/disk.img":   small,
		"/vm/big.img":    big,
		"/opt/eicar.com": testimage.EICAR(),
		"/etc/hello.txt": "hello\n",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	squash := append([]byte("hsqs"), make([]byte, 100)...)
	artifact, err := testimage.BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/vnd.example.squashfs", Content: squash}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"image": img, "artifact": artifact})
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

	for _, tt := range []struct {
		ref          string
		wantFindings []string
		wantSkipped  []string
	}{
		{"image", []string{"/opt/eicar.com present"}, []string{
			"/vm/big.img ext4 " + sum(big),
			"/vm/disk.img ext4 " + sum(small),
		}},
		{"artifact", nil, []string{extract.BlobPath + " squashfs " + sum(string(squash))}},
	} {
		t.Run(tt.ref, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = 4 * bufferLimit
			for _, wantCached := range []bool{false, true} {
				rep, err := s.Scan(context.Background(), reg.Ref(tt.ref), source.PlatformFilter{}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.wantFindings) {
					t.Errorf("findings = %v, want %v", got, tt.wantFindings)
				}
				var skipped []string
				for _, sk := range rep.Skipped() {
					if sk.Signature != extract.SigFilesystemImage {
						t.Errorf("skipped %+v", sk)
						continue
					}
					format, _, _ := strings.Cut(strings.TrimPrefix(sk.Reason, "filesystem or disk image ("), ")")
					skipped = append(skipped, sk.Path+" "+format+" "+sk.SHA256)
				}
				sort.Strings(skipped)
				if fmt.Sprint(skipped) != fmt.Sprint(tt.wantSkipped) || rep.Complete {
					t.Errorf("skipped = %v, complete = %v, want %v", skipped, rep.Complete, tt.wantSkipped)
				}
				// The second scan takes the layer from the cache, skipped images included.
				if cached := rep.Platforms[0].Layers[len(rep.Platforms[0].Layers)-1].Cached; cached != wantCached {
					t.Errorf("cached = %v, want %v", cached, wantCached)
				}
			}
		})
	}
}

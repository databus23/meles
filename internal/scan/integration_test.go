//go:build integration

package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/movray/meles/internal/engine/clamd"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// TestRealClamdStreamsLargeFile scans an archive above bufferLimit, which is
// streamed from the layer to clamd. clamd's StreamMaxLength, MaxFileSize and
// MaxScanSize must be at least 16M.
func TestRealClamdStreamsLargeFile(t *testing.T) {
	c := realClamd(t)

	// clamd detects EICAR by the hash of the whole file, so it goes into an
	// archive next to padding instead of being appended to it.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string]string{
		"padding.bin": strings.Repeat("meles", 2*bufferLimit/5),
		"eicar.com":   testimage.EICAR(),
	} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() <= bufferLimit {
		t.Fatalf("archive has %d bytes, want more than bufferLimit", buf.Len())
	}

	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	img, err := testimage.Build([]testimage.Layer{{CreatedBy: "COPY big.zip /", Files: map[string]string{"/big.zip": buf.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("big", img); err != nil {
		t.Fatal(err)
	}

	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true}}
	rep, err := s.Scan(context.Background(), reg.Ref("big"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != "/big.zip" || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, complete = %v", f, rep.Complete)
	}
}

// TestRealClamdAttestation scans an OCI artifact shaped like a BuildKit
// attestation: an empty config and layers that are no tar archive.
func TestRealClamdAttestation(t *testing.T) {
	c := realClamd(t)
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	img, err := testimage.Attestation(`{"_type":"https://in-toto.io/Statement/v1"}`, testimage.EICAR())
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("attestation", img); err != nil {
		t.Fatal(err)
	}

	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true}}
	rep, err := s.Scan(context.Background(), reg.Ref("attestation"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != extract.BlobPath || f[0].Layer != 2 || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, complete = %v", f, rep.Complete)
	}
}

// TestRealClamdConfig scans an OCI artifact without layers whose config is
// no JSON: the config is all there is to scan.
func TestRealClamdConfig(t *testing.T) {
	c := realClamd(t)
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	img, err := testimage.BuildArtifact("application/vnd.example.config", []byte(testimage.EICAR()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("artifact", img); err != nil {
		t.Fatal(err)
	}

	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 1, Source: source.Options{Insecure: true}}
	rep, err := s.Scan(context.Background(), reg.Ref("artifact"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != extract.ConfigPath || f[0].Layer != 0 || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, complete = %v", f, rep.Complete)
	}
}

// TestRealClamdFilesystemImage checks that clamd finds nothing in an ext4
// image of its own, so that meles reports it as skipped and never clean.
func TestRealClamdFilesystemImage(t *testing.T) {
	c := realClamd(t)
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/disk.img": ext4Image(0)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"vm": img})
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 1, Source: source.Options{Insecure: true}}
	rep, err := s.Scan(context.Background(), reg.Ref("vm"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sk := rep.Skipped()
	if len(rep.Findings()) != 0 || len(sk) != 1 || sk[0].Path != "/vm/disk.img" || sk[0].Signature != extract.SigFilesystemImage || rep.Complete {
		t.Errorf("findings = %+v, skipped = %+v, complete = %v", rep.Findings(), sk, rep.Complete)
	}
}

// TestRealClamdSquashfs scans a file in a squashfs image: clamd's EICAR
// hash signature only matches the file meles unpacked from it.
func TestRealClamdSquashfs(t *testing.T) {
	c := realClamd(t)
	// Padded, so that the image is compressed and EICAR is not in its raw
	// bytes as a file of its own.
	rootfs, err := testimage.Squashfs(map[string]string{"/etc/eicar.com": testimage.EICAR(), "/etc/padding": strings.Repeat("meles ", 10000)})
	if err != nil {
		t.Fatal(err)
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/rootfs.sqsh": string(rootfs)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"vm": img})
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true},
		Spool: spool.New(t.TempDir(), 64<<20)}
	rep, err := s.Scan(context.Background(), reg.Ref("vm"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != "/vm/rootfs.sqsh!/etc/eicar.com" || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
	}
}

// TestRealClamdInitramfs scans an initramfs with an early cpio before the
// xz-compressed main archive, as an OS image ships it: clamd does not look
// into the main archive, so EICAR in it is only found once meles unpacks
// it.
func TestRealClamdInitramfs(t *testing.T) {
	c := realClamd(t)
	early := testimage.Cpio(map[string]string{"/kernel/x86/microcode/GenuineIntel.bin": strings.Repeat("ucode ", 1000)})
	main := testimage.Cpio(map[string]string{"/usr/bin/eicar.com": testimage.EICAR(), "/etc/padding": strings.Repeat("meles ", 10000)})
	initrd := append(early, xzCompress(t, main)...)
	img, err := testimage.BuildArtifact("application/vnd.unknown.config.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/io.gardenlinux.initrd", Content: initrd}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"os": img})

	for _, tt := range []struct {
		name  string
		spool *spool.Spool
		want  string // the path of the finding, or "" for none
	}{
		// clamd alone: nothing found, but the report says it is incomplete.
		{"without a spool", nil, ""},
		{"unpacked", spool.New(t.TempDir(), 64<<20), "/(layer content)!/usr/bin/eicar.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true}, Spool: tt.spool}
			rep, err := s.Scan(context.Background(), reg.Ref("os"), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			f := rep.Findings()
			if tt.want == "" {
				if len(f) != 0 || rep.Complete || len(rep.Skipped()) != 1 || rep.Skipped()[0].Signature != extract.SigFilesystemImage {
					t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
				}
				return
			}
			if len(f) != 1 || f[0].Path != tt.want || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
				t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
			}
		})
	}
}

// TestRealClamdDisk scans a file in the ext4 filesystem of a GPT disk:
// clamd's EICAR hash signature only matches the file meles unpacked.
func TestRealClamdDisk(t *testing.T) {
	c := realClamd(t)
	disk, err := testimage.Disk("gpt", []testimage.Partition{{FS: "ext4", Files: map[string]string{"/etc/eicar.com": testimage.EICAR()}, Size: 16 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/disk.img": string(disk)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"vm": img})
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 64 << 20}, Concurrency: 2, Source: source.Options{Insecure: true},
		Spool: spool.New(t.TempDir(), 256<<20)}
	rep, err := s.Scan(context.Background(), reg.Ref("vm"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != "/vm/disk.img!p1/etc/eicar.com" || !rep.Complete {
		t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
	}
}

// TestRealClamdBlobOverMaxFileSize cuts off the stream of a layer that is
// no tar archive at the max file size: the next layer is still scanned.
func TestRealClamdBlobOverMaxFileSize(t *testing.T) {
	c := realClamd(t)
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	img, err := testimage.Attestation(strings.Repeat("meles", bufferLimit), testimage.EICAR())
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("attestation", img); err != nil {
		t.Fatal(err)
	}

	// One worker, so that the second layer goes through the same session.
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 2 * bufferLimit}, Concurrency: 1, Source: source.Options{Insecure: true}}
	rep, err := s.Scan(context.Background(), reg.Ref("attestation"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, sk := rep.Findings(), rep.Skipped()
	if len(f) != 1 || f[0].Layer != 2 || len(sk) != 1 || sk[0].Layer != 1 || sk[0].Signature != extract.SigMaxFileSize || sk[0].Size != 5*bufferLimit {
		t.Errorf("findings = %+v, skipped = %+v", f, sk)
	}
}

// TestRealClamdYaraRules needs a clamd with the default YARA rules
// (MELES_TEST_YARA=1): a match carries the rule's author and license.
func TestRealClamdYaraRules(t *testing.T) {
	if os.Getenv("MELES_TEST_YARA") == "" {
		t.Skip("MELES_TEST_YARA not set")
	}
	c := realClamd(t)
	cases := testimage.YaraCases()
	reg, err := testimage.Serve(cases)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	s := &Scanner{Engine: c, Concurrency: 2, Source: source.Options{Insecure: true}}
	for _, tc := range cases {
		rep, err := s.Scan(context.Background(), reg.Ref(tc.Name), source.PlatformFilter{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		f := rep.Findings()
		if len(f) != len(tc.Want) {
			t.Fatalf("%s: findings = %+v, want %v", tc.Name, f, tc.Want)
		}
		for i, want := range tc.Want {
			if got := f[i].Path + " " + f[i].Status; got != want || f[i].Rule == nil || f[i].Rule.Author == "" || f[i].Rule.License == "" {
				t.Errorf("%s: finding %q (rule %+v), want %q with rule author and license", tc.Name, got, f[i].Rule, want)
			}
		}
		if !strings.Contains(rep.Engine.Signatures, "+rules.") && os.Getenv("MELES_CLAMD_TOKEN") != "" {
			t.Errorf("signature version %q without the rules hash of the clamd-proxy", rep.Engine.Signatures)
		}
	}
}

func realClamd(t *testing.T) *clamd.Client {
	t.Helper()
	addr := os.Getenv("MELES_TEST_CLAMD")
	if addr == "" {
		t.Skip("MELES_TEST_CLAMD not set")
	}
	c, err := clamd.New(addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Token = os.Getenv("MELES_CLAMD_TOKEN")
	if ca := os.Getenv("MELES_CLAMD_CA"); ca != "" {
		if c.TLSConfig, err = clamd.LoadCA(ca); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// The root filesystem image in an initramfs is unpacked too.
func TestRealClamdImageInInitramfs(t *testing.T) {
	c := realClamd(t)
	root, err := testimage.Squashfs(map[string]string{"/etc/eicar.com": testimage.EICAR(), "/etc/padding": strings.Repeat("meles ", 10000)})
	if err != nil {
		t.Fatal(err)
	}
	initrd := xzCompress(t, testimage.Cpio(map[string]string{"/root.img": string(root)}))
	img, err := testimage.BuildArtifact("application/vnd.unknown.config.v1+json", []byte(`{}`),
		[]testimage.ArtifactLayer{{MediaType: "application/io.gardenlinux.initrd", Content: initrd}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"os": img})
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true},
		Spool: spool.New(t.TempDir(), 64<<20)}
	rep, err := s.Scan(context.Background(), reg.Ref("os"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != "/(layer content)!/root.img!/etc/eicar.com" || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
	}
}

func TestRealClamdEROFS(t *testing.T) {
	c := realClamd(t)
	rootfs, err := testimage.EROFS()
	if err != nil {
		t.Fatal(err)
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/vm/rootfs.erofs": string(rootfs)}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"vm": img})
	s := &Scanner{Engine: c, Limits: extract.Limits{MaxFileSize: 16 << 20}, Concurrency: 2, Source: source.Options{Insecure: true},
		Spool: spool.New(t.TempDir(), 64<<20)}
	rep, err := s.Scan(context.Background(), reg.Ref("vm"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The EICAR hash signature matches the file that is EICAR, not
	// big.bin, which only holds it.
	f := rep.Findings()
	if len(f) != 1 || f[0].Path != "/vm/rootfs.erofs!/etc/eicar.com" || !strings.Contains(strings.ToUpper(f[0].Signature), "EICAR") || !rep.Complete {
		t.Errorf("findings = %+v, skipped = %+v, complete = %v", f, rep.Skipped(), rep.Complete)
	}
}

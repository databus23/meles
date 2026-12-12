package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/testimage"
)

func newScanner(e *fake.Engine, c *Cache) *Scanner {
	return &Scanner{
		Engine:      e,
		Limits:      extract.Limits{MaxFileSize: 1 << 20},
		Concurrency: 3,
		Cache:       c,
		Source:      source.Options{Insecure: true},
	}
}

func findings(r *Report) []string {
	var out []string
	for _, f := range r.Findings() {
		out = append(out, f.Path+" "+f.Status)
	}
	return out
}

func TestScanCases(t *testing.T) {
	cases := testimage.Cases()
	reg, err := testimage.Serve(cases)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	s := newScanner(&fake.Engine{}, NewCache(100))
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			rep, err := s.Scan(context.Background(), reg.Ref(c.Name), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := findings(rep)
			if fmt.Sprint(got) != fmt.Sprint(c.Want) {
				t.Errorf("findings = %v, want %v", got, c.Want)
			}
			if rep.Infected() != (len(c.Want) > 0) {
				t.Errorf("Infected = %v", rep.Infected())
			}
		})
	}
}

func TestScanWhiteoutDetails(t *testing.T) {
	reg, err := testimage.Serve(testimage.Cases())
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	rep, err := newScanner(&fake.Engine{}, nil).Scan(context.Background(), reg.Ref("eicar-whiteout"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings()[0]
	if f.Layer != 2 || f.HiddenByLayer != 4 || f.HiddenHow != "whiteout" || f.CreatedBy != "COPY eicar.com /tmp/payload/" {
		t.Errorf("finding = %+v", f)
	}
}

func TestScanMultiArch(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// The arm64 variant is infected, amd64 is clean: scanning only the host
	// platform of a typical CI runner would miss it.
	amd, err := testimage.BuildPlatform([]testimage.Layer{{CreatedBy: "COPY a /", Files: map[string]string{"/a": "clean"}}}, v1.Platform{OS: "linux", Architecture: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	arm, err := testimage.BuildPlatform([]testimage.Layer{{CreatedBy: "COPY a /", Files: map[string]string{"/a": testimage.EICAR()}}}, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"})
	if err != nil {
		t.Fatal(err)
	}
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}}},
	)
	if err := reg.Push("multi", idx); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		platforms     string
		wantPlatforms int
		wantInfected  bool
		wantErr       error
	}{
		{"all", 2, true, nil},
		{"linux/amd64", 1, false, nil},
		{"linux/arm64", 1, true, nil},
		{"linux/amd64,linux/arm64", 2, true, nil},
		{"linux/s390x", 0, false, source.ErrNoPlatform},
	}
	s := newScanner(&fake.Engine{}, nil)
	for _, tt := range tests {
		t.Run(tt.platforms, func(t *testing.T) {
			pf, err := source.ParsePlatforms(tt.platforms)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := s.Scan(context.Background(), reg.Ref("multi"), pf, nil)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Platforms) != tt.wantPlatforms || rep.Infected() != tt.wantInfected {
				t.Errorf("platforms = %d, infected = %v", len(rep.Platforms), rep.Infected())
			}
		})
	}
}

func TestScanCache(t *testing.T) {
	reg, err := testimage.Serve(testimage.Cases())
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	e := &fake.Engine{}
	s := newScanner(e, NewCache(100))
	ctx := context.Background()
	ref := reg.Ref("eicar-whiteout")

	if _, err := s.Scan(ctx, ref, source.PlatformFilter{}, nil); err != nil {
		t.Fatal(err)
	}
	first := e.Scans.Load()
	rep, err := s.Scan(ctx, ref, source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Scans.Load() != first {
		t.Errorf("second scan used the engine %d times, want cache", e.Scans.Load()-first)
	}
	if len(rep.Findings()) != 1 || !rep.Platforms[0].Layers[1].Cached {
		t.Errorf("cached report wrong: %v", findings(rep))
	}

	// A signature update invalidates the cache.
	e.Signatures = "2"
	if _, err := s.Scan(ctx, ref, source.PlatformFilter{}, nil); err != nil {
		t.Fatal(err)
	}
	if e.Scans.Load() == first {
		t.Error("signature update did not cause a rescan")
	}
}

func TestScanEngineError(t *testing.T) {
	reg, err := testimage.Serve(testimage.Cases())
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	e := &fake.Engine{Err: errors.New("engine down")}
	if _, err := newScanner(e, nil).Scan(context.Background(), reg.Ref("clean"), source.PlatformFilter{}, nil); err == nil {
		t.Fatal("want error; an engine failure must never look clean")
	}
}

// Files above bufferLimit are streamed from the layer to the engine instead
// of being read into memory first.
func TestScanStreamsLargeFiles(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	big := strings.Repeat("a", bufferLimit+1)
	img, err := testimage.Build([]testimage.Layer{{CreatedBy: "COPY . /", Files: map[string]string{
		"/a-small":     "clean",
		"/b-big-clean": big,
		"/c-big-evil":  big + testimage.EICAR(),
		"/d-small":     testimage.EICAR(),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("big", img); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		engine      *fake.Engine
		want        []string
		wantSkipped int
		wantErr     bool
	}{
		{"findings", &fake.Engine{}, []string{"/c-big-evil present", "/d-small present"}, 0, false},
		// Like clamd with a StreamMaxLength below --max-file-size: the big
		// files are skipped, the rest is still scanned.
		{"engine size limit", &fake.Engine{MaxSize: bufferLimit}, []string{"/d-small present"}, 2, false},
		{"engine error", &fake.Engine{Err: errors.New("engine down")}, nil, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(tt.engine, nil)
			s.Limits.MaxFileSize = 4 * bufferLimit
			rep, err := s.Scan(context.Background(), reg.Ref("big"), source.PlatformFilter{}, nil)
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
			if n := len(rep.Skipped()); n != tt.wantSkipped || rep.Complete != (n == 0) || rep.Platforms[0].Files != 5 { // 4 files and the config
				t.Errorf("skipped = %v, complete = %v, files = %d", rep.Skipped(), rep.Complete, rep.Platforms[0].Files)
			}
			// Flagged and skipped files carry the hash of their full
			// content, streamed or not, for ignore rules.
			content := map[string]string{"/b-big-clean": big, "/c-big-evil": big + testimage.EICAR(), "/d-small": testimage.EICAR()}
			for _, f := range rep.Findings() {
				if want := sha256.Sum256([]byte(content[f.Path])); f.SHA256 != hex.EncodeToString(want[:]) {
					t.Errorf("finding %s: sha256 %q", f.Path, f.SHA256)
				}
			}
			for _, sk := range rep.Skipped() {
				if want := sha256.Sum256([]byte(content[sk.Path])); sk.SHA256 != hex.EncodeToString(want[:]) || sk.Signature != extract.SigEngineTooBig {
					t.Errorf("skipped %s: sha256 %q, signature %q", sk.Path, sk.SHA256, sk.Signature)
				}
			}
		})
	}
}

// A layer with files the engine refused is not cached: they are scanned
// once the engine's limits are raised.
func TestScanDoesNotCacheEngineLimits(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{"/big": strings.Repeat("a", 100) + testimage.EICAR()}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Push("big", img); err != nil {
		t.Fatal(err)
	}

	e := &fake.Engine{MaxSize: 50}
	s := newScanner(e, NewCache(100))
	ctx := context.Background()
	rep, err := s.Scan(ctx, reg.Ref("big"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Complete || rep.Infected() {
		t.Fatalf("complete = %v, infected = %v, want an incomplete report", rep.Complete, rep.Infected())
	}
	e.MaxSize = 0
	if rep, err = s.Scan(ctx, reg.Ref("big"), source.PlatformFilter{}, nil); err != nil {
		t.Fatal(err)
	}
	if !rep.Complete || !rep.Infected() {
		t.Errorf("after raising the limit: complete = %v, infected = %v", rep.Complete, rep.Infected())
	}
}

// An image saved to a local archive is scanned like one in a registry.
func TestScanLocalInput(t *testing.T) {
	var c testimage.Case
	for _, tc := range testimage.Cases() {
		if tc.Name == "eicar-whiteout" {
			c = tc
		}
	}
	img, err := testimage.Build(c.Layers)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AppendImage(img, layout.WithAnnotations(map[string]string{"io.containerd.image.name": "docker.io/acme/app:1"})); err != nil {
		t.Fatal(err)
	}
	s := newScanner(&fake.Engine{}, NewCache(100))
	rep, err := s.Scan(context.Background(), "", source.PlatformFilter{}, nil, WithInput(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(c.Want) {
		t.Errorf("findings = %v, want %v", got, c.Want)
	}
	if rep.Ref != "docker.io/acme/app:1" || rep.Input != dir || rep.Platforms[0].Layers[1].CreatedBy == "" {
		t.Errorf("ref %q, input %q, layers %+v", rep.Ref, rep.Input, rep.Platforms[0].Layers)
	}
}

// OCI artifacts other than images have no rootfs.diff_ids in their config:
// their layers are identified by the blob digest.
func TestScanArtifacts(t *testing.T) {
	chart, err := testimage.TarGzip(map[string]string{
		"/mychart/Chart.yaml":           "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"/mychart/templates/eicar.yaml": testimage.EICAR(),
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	eicarTar, err := testimage.Tar(map[string]string{"/opt/eicar.com": testimage.EICAR()})
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	eicarTarZstd := zw.EncodeAll(eicarTar, nil)
	eicarTarGzip, err := testimage.TarGzip(map[string]string{"/opt/eicar.com": testimage.EICAR()})
	if err != nil {
		t.Fatal(err)
	}
	eicar := []byte(testimage.EICAR())
	eicarSum := sha256.Sum256(eicar)
	eicarDiffID := "sha256:" + hex.EncodeToString(eicarSum[:])
	otherDiffID := "sha256:" + strings.Repeat("0", 64)
	// imageConfig is the config of an image with diffIDs.
	imageConfig := func(diffIDs ...string) string {
		b, err := json.Marshal(v1.ConfigFile{RootFS: v1.RootFS{Type: "layers", DiffIDs: hashes(t, diffIDs)}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	inToto := []testimage.ArtifactLayer{{MediaType: "application/vnd.in-toto+json", Content: eicar}}

	tests := []struct {
		name       string
		configType types.MediaType
		config     string
		layers     []testimage.ArtifactLayer
		want       []string
		wantDiffID string
		wantErr    string
	}{
		{"helm chart", "application/vnd.cncf.helm.config.v1+json", `{"name":"mychart","version":"0.1.0"}`,
			[]testimage.ArtifactLayer{{MediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip", Content: chart}},
			[]string{"/mychart/templates/eicar.yaml present"}, "", ""},
		{"uncompressed tar", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{{MediaType: "application/vnd.oci.image.layer.v1.tar", Content: eicarTar}},
			[]string{"/opt/eicar.com present"}, "", ""},
		{"zstd tar", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{{MediaType: "application/vnd.oci.image.layer.v1.tar+zstd", Content: eicarTarZstd}},
			[]string{"/opt/eicar.com present"}, "", ""},
		// A layer that is no tar archive is scanned as one file.
		{"attestation", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{
				{MediaType: "application/vnd.in-toto+json", Content: []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)},
				{MediaType: "application/vnd.in-toto+json", Content: eicar},
			},
			[]string{"/(layer content) present"}, "", ""},
		// A tar archive is walked whatever its media type, so that its
		// findings name the file.
		{"tar of another media type", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{{MediaType: "application/octet-stream", Content: eicarTar}},
			[]string{"/opt/eicar.com present"}, "", ""},
		{"gzip tar of another media type", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{{MediaType: "application/octet-stream", Content: eicarTarGzip}},
			[]string{"/opt/eicar.com present"}, "", ""},
		// A layer whose media type says tar is never scanned as one file:
		// if it is no tar archive, the scan fails.
		{"no tar of a docker zstd tar media type", "application/vnd.oci.empty.v1+json", `{}`,
			[]testimage.ArtifactLayer{{MediaType: "application/vnd.docker.image.rootfs.diff.tar.zstd", Content: zw.EncodeAll(eicar, nil)}},
			nil, "", "read tar"},
		// A config with diffIDs is trusted only once the layer matches it,
		// whatever the layer is.
		{"diffID of a layer that is no tar archive", "application/vnd.oci.image.config.v1+json", imageConfig(eicarDiffID),
			inToto, []string{"/(layer content) present"}, eicarDiffID, ""},
		{"wrong diffID", "application/vnd.oci.image.config.v1+json", imageConfig(otherDiffID),
			inToto, nil, "", "content does not match diffID"},
		{"diffIDs in the wrong count", "application/vnd.oci.image.config.v1+json", imageConfig(eicarDiffID, otherDiffID),
			inToto, nil, "", "mismatched fs layers"},
	}
	s := newScanner(&fake.Engine{}, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img, err := testimage.BuildArtifact(tt.configType, []byte(tt.config), tt.layers)
			if err != nil {
				t.Fatal(err)
			}
			if err := reg.Push("artifact", img); err != nil {
				t.Fatal(err)
			}
			rep, err := s.Scan(context.Background(), reg.Ref("artifact"), source.PlatformFilter{}, nil)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
			for _, l := range rep.Platforms[0].Layers {
				if l.DiffID != tt.wantDiffID || l.Digest == "" {
					t.Errorf("layer %+v, want a digest and diffID %q", l, tt.wantDiffID)
				}
			}
		})
	}
}

func hashes(t *testing.T, ss []string) []v1.Hash {
	t.Helper()
	var out []v1.Hash
	for _, s := range ss {
		h, err := v1.NewHash(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

// A layer whose media type says tar is read as tar, never answered from
// the cache by the same blob read as one file under another media type.
func TestScanCacheByMediaType(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	s := newScanner(&fake.Engine{}, NewCache(100))
	for _, tt := range []struct {
		mediaType types.MediaType
		want      []string
		wantErr   string
	}{
		{"application/octet-stream", []string{"/(layer content) present"}, ""},
		{"application/vnd.oci.image.layer.v1.tar", nil, "read tar"},
		{"application/octet-stream", []string{"/(layer content) present"}, ""},
	} {
		img, err := testimage.BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`),
			[]testimage.ArtifactLayer{{MediaType: tt.mediaType, Content: []byte(testimage.EICAR())}})
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Push("artifact", img); err != nil {
			t.Fatal(err)
		}
		rep, err := s.Scan(context.Background(), reg.Ref("artifact"), source.PlatformFilter{}, nil)
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%s: err = %v, want %q", tt.mediaType, err, tt.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("%s: findings = %v, want %v", tt.mediaType, got, tt.want)
		}
	}
}

// The size of a layer that is no tar archive is only known once it was read:
// the limits apply to it all the same.
func TestScanBlobLimits(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	small := strings.Repeat("a", 200) + testimage.EICAR()
	big := strings.Repeat("a", 2*bufferLimit) + testimage.EICAR()
	tests := []struct {
		name    string
		content string
		limits  extract.Limits
		engine  *fake.Engine
		want    []string
		// wantSkipped is the signature of the one skipped file, if any.
		wantSkipped string
		wantErr     error
	}{
		{"in memory within max file size", small, extract.Limits{MaxFileSize: 1000}, &fake.Engine{}, []string{"/(layer content) present"}, "", nil},
		{"in memory over max file size", small, extract.Limits{MaxFileSize: 100}, &fake.Engine{}, nil, extract.SigMaxFileSize, nil},
		{"streamed within max file size", big, extract.Limits{MaxFileSize: 4 * bufferLimit}, &fake.Engine{}, []string{"/(layer content) present"}, "", nil},
		{"streamed over max file size", big, extract.Limits{MaxFileSize: bufferLimit + 1}, &fake.Engine{}, nil, extract.SigMaxFileSize, nil},
		{"refused by the engine", big, extract.Limits{MaxFileSize: 4 * bufferLimit}, &fake.Engine{MaxSize: bufferLimit}, nil, extract.SigEngineTooBig, nil},
		// The rest of a refused stream is read for its hash: it may turn
		// out to be over the max file size.
		{"refused by the engine over max file size", big, extract.Limits{MaxFileSize: bufferLimit * 3 / 2}, &fake.Engine{MaxSize: bufferLimit}, nil, extract.SigMaxFileSize, nil},
		{"over max layer size", small, extract.Limits{MaxLayerSize: 100}, &fake.Engine{}, nil, "", extract.ErrLimitExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img, err := testimage.Attestation(tt.content)
			if err != nil {
				t.Fatal(err)
			}
			if err := reg.Push("blob", img); err != nil {
				t.Fatal(err)
			}
			s := newScanner(tt.engine, nil)
			s.Limits = tt.limits
			rep, err := s.Scan(context.Background(), reg.Ref("blob"), source.PlatformFilter{}, nil)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
			// Flagged and skipped content carries its size and the hash of
			// all of it, for ignore rules.
			sum := sha256.Sum256([]byte(tt.content))
			for _, f := range rep.Findings() {
				if f.SHA256 != hex.EncodeToString(sum[:]) {
					t.Errorf("finding %s: sha256 %q", f.Path, f.SHA256)
				}
			}
			skipped := rep.Skipped()
			if tt.wantSkipped == "" {
				if len(skipped) != 0 || !rep.Complete {
					t.Errorf("skipped = %+v, complete = %v", skipped, rep.Complete)
				}
				return
			}
			if len(skipped) != 1 || rep.Complete {
				t.Fatalf("skipped = %+v, complete = %v, want one skipped file", skipped, rep.Complete)
			}
			sk := skipped[0]
			if sk.Path != extract.BlobPath || sk.Signature != tt.wantSkipped || sk.Size != int64(len(tt.content)) || sk.SHA256 != hex.EncodeToString(sum[:]) {
				t.Errorf("skipped %+v", sk)
			}
		})
	}
}

// The config of an artifact may hold anything: it is scanned as one file,
// and parsed only if it is an image config.
func TestScanConfig(t *testing.T) {
	reg, err := testimage.Serve(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	eicar := testimage.EICAR()
	clean := []testimage.ArtifactLayer{{MediaType: "application/vnd.in-toto+json", Content: []byte(`{}`)}}
	// EICAR holds a backslash, so it never appears as such in JSON: an
	// image config is checked to be scanned, not to be flagged.
	imageConfig, err := json.Marshal(v1.ConfigFile{OS: "linux", Architecture: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	bigConfig := strings.Repeat("x", 2<<10)

	tests := []struct {
		name         string
		configType   types.MediaType
		config       string
		layers       []testimage.ArtifactLayer
		maxFileSize  int64
		want         []string
		wantSkipped  []string
		wantPlatform string
		wantErr      string
	}{
		// Without layers, the config is all there is to scan.
		{"artifact without layers", "application/vnd.example.config", eicar, nil, 0,
			[]string{"/(config) present"}, nil, "", ""},
		// Such a config is not parsed: it need not be JSON.
		{"config that is no json", "application/vnd.example.config", eicar, clean, 0,
			[]string{"/(config) present"}, nil, "", ""},
		{"clean config that is no json", "application/vnd.example.config", "not json", clean, 0,
			nil, nil, "", ""},
		{"image config", "application/vnd.oci.image.config.v1+json", string(imageConfig), nil, 0,
			nil, nil, "linux/amd64", ""},
		// An image config is parsed: if it is no JSON, the scan fails.
		{"image config that is no json", "application/vnd.oci.image.config.v1+json", eicar, clean, 0,
			nil, nil, "", "config"},
		// A config over the maximum file size is skipped without reading it.
		{"config over max file size", "application/vnd.example.config", bigConfig, clean, 1 << 10,
			nil, []string{"/(config)"}, "", ""},
		{"image config over max file size", "application/vnd.oci.image.config.v1+json", `{"os":"linux","x":"` + bigConfig + `"}`, clean, 1 << 10,
			nil, nil, "", "larger than max file size"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img, err := testimage.BuildArtifact(tt.configType, []byte(tt.config), tt.layers)
			if err != nil {
				t.Fatal(err)
			}
			if err := reg.Push("artifact", img); err != nil {
				t.Fatal(err)
			}
			s := newScanner(&fake.Engine{}, nil)
			s.Limits.MaxFileSize = tt.maxFileSize
			rep, err := s.Scan(context.Background(), reg.Ref("artifact"), source.PlatformFilter{}, nil)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
			for _, f := range rep.Findings() {
				if f.Layer != 0 || f.SHA256 == "" {
					t.Errorf("finding %+v, want layer 0 and a sha256", f)
				}
			}
			var skipped []string
			for _, sk := range rep.Skipped() {
				if sk.Layer != 0 || sk.SHA256 == "" {
					t.Errorf("skipped %+v, want layer 0 and a sha256", sk)
				}
				skipped = append(skipped, sk.Path)
			}
			if fmt.Sprint(skipped) != fmt.Sprint(tt.wantSkipped) || rep.Complete != (len(skipped) == 0) {
				t.Errorf("skipped = %v, complete = %v, want %v", skipped, rep.Complete, tt.wantSkipped)
			}
			p := rep.Platforms[0]
			if wantFiles := 1 - len(skipped); p.Config.Files != wantFiles {
				t.Errorf("config files = %d, want %d", p.Config.Files, wantFiles)
			}
			if p.Platform != tt.wantPlatform || p.Config.MediaType != string(tt.configType) || p.Config.Digest == "" {
				t.Errorf("platform %q, config %+v", p.Platform, p.Config)
			}
		})
	}
}

// The result for a config is cached like that of a layer.
func TestScanConfigCache(t *testing.T) {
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
	e := &fake.Engine{}
	s := newScanner(e, NewCache(100))
	for i, wantCached := range []bool{false, true} {
		rep, err := s.Scan(context.Background(), reg.Ref("artifact"), source.PlatformFilter{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := findings(rep); fmt.Sprint(got) != "[/(config) present]" || rep.Platforms[0].Config.Cached != wantCached {
			t.Errorf("scan %d: findings = %v, config %+v", i+1, got, rep.Platforms[0].Config)
		}
	}
	if n := e.Scans.Load(); n != 1 {
		t.Errorf("engine scanned %d streams, want 1", n)
	}
}

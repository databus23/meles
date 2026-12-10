// Package testimage builds images with EICAR test files at runtime and
// serves them from an in-memory registry. It backs the tests and
// `meles selftest`, which checks the whole chain (registry pull, layer
// extraction, engine) without an EICAR image in any real registry.
package testimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// EICAR returns the EICAR test string. It is assembled at runtime so that
// source files and binaries do not trigger virus scanners themselves.
func EICAR() string {
	return strings.Join([]string{`X5O!P%@AP[4\PZX54(P^)7CC)7}$`, "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*"}, "")
}

// Layer is one layer of a test image.
type Layer struct {
	CreatedBy string
	Files     map[string]string
}

// Case is a test image and the result meles must report for it.
type Case struct {
	Name   string
	Layers []Layer
	// Want lists the expected findings as "path status", e.g.
	// "/opt/eicar.com present". Empty means clean.
	Want []string
}

var base = Layer{"COPY hello.txt /etc/", map[string]string{"/etc/hello.txt": "hello\n"}}

// Cases returns the standard test images.
func Cases() []Case {
	return []Case{
		{Name: "clean", Layers: []Layer{base}},
		{Name: "eicar-present", Layers: []Layer{base,
			{"COPY eicar.com /opt/", map[string]string{"/opt/eicar.com": EICAR()}},
		}, Want: []string{"/opt/eicar.com present"}},
		{Name: "eicar-whiteout", Layers: []Layer{base,
			{"COPY eicar.com /tmp/payload/", map[string]string{"/tmp/payload/eicar.com": EICAR()}},
			{"RUN echo noop", map[string]string{"/etc/motd": "hi\n"}},
			{"RUN rm /tmp/payload/eicar.com", map[string]string{"/tmp/payload/.wh.eicar.com": ""}},
		}, Want: []string{"/tmp/payload/eicar.com deleted"}},
		{Name: "eicar-opaque", Layers: []Layer{base,
			{"COPY eicar.com /data/", map[string]string{"/data/eicar.com": EICAR()}},
			{"RUN rm -rf /data && mkdir /data && echo replaced > /data/readme.txt",
				map[string]string{"/data/.wh..wh..opq": "", "/data/readme.txt": "replaced\n"}},
		}, Want: []string{"/data/eicar.com deleted"}},
		{Name: "eicar-whiteout-content", Layers: []Layer{base,
			{"COPY .wh.eicar.com /opt/", map[string]string{"/opt/.wh.eicar.com": EICAR()}},
		}, Want: []string{"/opt/.wh.eicar.com deleted"}},
	}
}

// YaraCases returns test images for the default YARA rules
// (charts/meles/rules); clamd must have loaded them. The files are harmless:
// old and current XMRig configurations and ELF headers with the strings of
// xmrig-proxy and ariominer, but no program.
func YaraCases() []Case {
	config := "{\n    \"algo\": \"cryptonight\",  // cryptonight (default) or cryptonight-lite\n    \"threads\": 1\n}\n"
	// Written with _ and put together at runtime: meles is an ELF binary
	// itself and must not match MELES_Miner_XMRig_Proxy.
	proxy := strings.NewReplacer("xmrig_proxy", "xmrig-proxy", "xmrig_com", "xmrig.com").
		Replace("\x7fELF\x00Usage: xmrig_proxy [OPTIONS]\x00donate.ssl.xmrig_com\x00")
	ariominer := "\x7fELF\x00" + strings.ReplaceAll("Arionum_CPU/GPU_Miner", "_", " ") + "\x00ariopool_client\x00"
	pools := `{"donate-level": 1, "pools": [{"url": "pool.invalid:3333", "user": "wallet"}]}`
	return []Case{
		{Name: "yara-xmrig-config", Layers: []Layer{base,
			{"COPY config.json /opt/miner/", map[string]string{"/opt/miner/config.json": config}},
		}, Want: []string{"/opt/miner/config.json present"}},
		{Name: "yara-xmrig-proxy", Layers: []Layer{base,
			{"COPY xmrig-proxy /opt/miner/", map[string]string{"/opt/miner/xmrig-proxy": proxy}},
		}, Want: []string{"/opt/miner/xmrig-proxy present"}},
		{Name: "yara-ariominer", Layers: []Layer{base,
			{"COPY ariominer /opt/miner/", map[string]string{"/opt/miner/ariominer": ariominer}},
		}, Want: []string{"/opt/miner/ariominer present"}},
		{Name: "yara-xmrig-pools", Layers: []Layer{base,
			{"COPY pools.json /opt/miner/", map[string]string{"/opt/miner/pools.json": pools}},
		}, Want: []string{"/opt/miner/pools.json present"}},
	}
}

// Registry is an in-memory registry with the test images.
type Registry struct {
	srv  *httptest.Server
	Host string
	// auth holds "user:password" once RequireAuth was called.
	auth atomic.Pointer[[2]string]
}

// RequireAuth makes the registry refuse requests without these basic auth
// credentials, like a private registry. Push before calling it.
func (r *Registry) RequireAuth(user, password string) {
	r.auth.Store(&[2]string{user, password})
}

func (r *Registry) checkAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if want := r.auth.Load(); want != nil {
			if u, p, ok := req.BasicAuth(); !ok || u != want[0] || p != want[1] {
				w.Header().Set("WWW-Authenticate", `Basic realm="testimage"`)
				http.Error(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`, http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

// Close stops the registry.
func (r *Registry) Close() { r.srv.Close() }

// Ref returns the reference of a test image in the registry.
func (r *Registry) Ref(name string) string {
	return r.Host + "/selftest/" + name + ":latest"
}

// Serve starts an in-memory registry and pushes the given cases to it.
// References must be parsed with name.Insecure (plain HTTP).
func Serve(cases []Case) (*Registry, error) {
	reg := &Registry{}
	reg.srv = httptest.NewServer(reg.checkAuth(registry.New(registry.Logger(log.New(io.Discard, "", 0)))))
	reg.Host = strings.TrimPrefix(reg.srv.URL, "http://")
	for _, c := range cases {
		img, err := Build(c.Layers)
		if err != nil {
			reg.Close()
			return nil, fmt.Errorf("build %s: %w", c.Name, err)
		}
		if err := reg.Push(c.Name, img); err != nil {
			reg.Close()
			return nil, err
		}
	}
	return reg, nil
}

// Push stores an image or index under the given name.
func (r *Registry) Push(name string, img remote.Taggable) error {
	ref, err := nameRef(r.Ref(name))
	if err != nil {
		return err
	}
	switch v := img.(type) {
	case v1.ImageIndex:
		err = remote.WriteIndex(ref, v)
	case v1.Image:
		err = remote.Write(ref, v)
	default:
		return fmt.Errorf("push %s: unsupported type %T", name, img)
	}
	if err != nil {
		return fmt.Errorf("push %s: %w", name, err)
	}
	return nil
}

func nameRef(s string) (name.Reference, error) {
	r, err := name.ParseReference(s, name.Insecure)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", s, err)
	}
	return r, nil
}

// Build creates a linux/amd64 image from layers.
func Build(layers []Layer) (v1.Image, error) {
	return BuildPlatform(layers, v1.Platform{OS: "linux", Architecture: "amd64"})
}

// BuildPlatform creates an image for platform p from layers.
func BuildPlatform(layers []Layer, p v1.Platform) (v1.Image, error) {
	img := empty.Image
	for _, tl := range layers {
		b, err := Tar(tl.Files)
		if err != nil {
			return nil, err
		}
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(b)), nil
		})
		if err != nil {
			return nil, fmt.Errorf("layer: %w", err)
		}
		img, err = mutate.Append(img, mutate.Addendum{Layer: l, History: v1.History{CreatedBy: tl.CreatedBy}})
		if err != nil {
			return nil, fmt.Errorf("append layer: %w", err)
		}
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture, cf.Variant = p.OS, p.Architecture, p.Variant
	return mutate.ConfigFile(img, cf)
}

// ArtifactLayer is a layer of an OCI artifact. Content is the blob as stored
// in the registry.
type ArtifactLayer struct {
	MediaType types.MediaType
	Content   []byte
}

// BuildArtifact creates an OCI artifact such as a Helm chart or a BuildKit
// attestation: the config is stored as given, so unlike the config of an
// image it has no rootfs.diff_ids.
func BuildArtifact(configType types.MediaType, config []byte, layers []ArtifactLayer) (v1.Image, error) {
	a := &artifact{config: config, layers: map[v1.Hash]v1.Layer{}}
	cfgDigest, cfgSize, err := v1.SHA256(bytes.NewReader(config))
	if err != nil {
		return nil, fmt.Errorf("config digest: %w", err)
	}
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		Config:        v1.Descriptor{MediaType: configType, Digest: cfgDigest, Size: cfgSize},
	}
	for _, al := range layers {
		l := static.NewLayer(al.Content, al.MediaType)
		d, err := l.Digest()
		if err != nil {
			return nil, fmt.Errorf("layer digest: %w", err)
		}
		a.layers[d] = l
		m.Layers = append(m.Layers, v1.Descriptor{MediaType: al.MediaType, Digest: d, Size: int64(len(al.Content))})
	}
	if a.manifest, err = json.Marshal(m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return partial.CompressedToImage(a)
}

// Attestation creates an OCI artifact shaped like a BuildKit attestation:
// the empty config and one in-toto layer per content, none a tar archive.
func Attestation(contents ...string) (v1.Image, error) {
	var layers []ArtifactLayer
	for _, c := range contents {
		layers = append(layers, ArtifactLayer{MediaType: "application/vnd.in-toto+json", Content: []byte(c)})
	}
	return BuildArtifact("application/vnd.oci.empty.v1+json", []byte(`{}`), layers)
}

type artifact struct {
	config, manifest []byte
	layers           map[v1.Hash]v1.Layer
}

func (a *artifact) RawConfigFile() ([]byte, error)      { return a.config, nil }
func (a *artifact) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }
func (a *artifact) RawManifest() ([]byte, error)        { return a.manifest, nil }
func (a *artifact) LayerByDigest(h v1.Hash) (partial.CompressedLayer, error) {
	l, ok := a.layers[h]
	if !ok {
		return nil, fmt.Errorf("unknown layer %s", h)
	}
	return l, nil
}

// TarGzip returns a gzip-compressed tar archive of files.
func TarGzip(files map[string]string) ([]byte, error) {
	b, err := Tar(files)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	return buf.Bytes(), nil
}

// Tar returns a tar archive of files.
func Tar(files map[string]string) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		content := files[n]
		h := &tar.Header{Name: strings.TrimPrefix(n, "/"), Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(h); err != nil {
			return nil, fmt.Errorf("tar header %s: %w", n, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			return nil, fmt.Errorf("tar write %s: %w", n, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("tar close: %w", err)
	}
	return buf.Bytes(), nil
}

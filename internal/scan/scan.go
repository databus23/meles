// Package scan scans container images layer by layer: it pulls an image,
// streams every file of every layer to a scan engine and works out which
// findings are visible in the final filesystem and which were deleted by a
// later layer but are still shipped with the image.
package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"golang.org/x/sync/errgroup"

	"github.com/movray/meles/internal/engine"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/yararules"
)

// EngineError is a failure of the scan engine itself (unreachable, timeout,
// protocol error), as opposed to one of the image or its registry. The
// operator's scan gate treats it like an outage of meles.
type EngineError struct{ Err error }

func (e *EngineError) Error() string { return e.Err.Error() }
func (e *EngineError) Unwrap() error { return e.Err }

// IsEngineError reports whether err is (or wraps) an EngineError.
func IsEngineError(err error) bool {
	var e *EngineError
	return errors.As(err, &e)
}

// errReader remembers the error of the reader it wraps, so that a failed
// read of the layer is not mistaken for a failure of the engine.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
	}
	return n, err
}

// Scanner scans images. It is safe for concurrent use if its Engine is.
type Scanner struct {
	Engine engine.Engine
	Limits extract.Limits
	// Concurrency is the number of parallel engine sessions per scan.
	Concurrency int
	// Cache is optional. It is shared between scans.
	Cache  *Cache
	Source source.Options
	Logger *slog.Logger
	// Spool holds images that are unpacked with random access (squashfs,
	// ext4, FAT, partitioned disks). Without one they are reported as
	// skipped.
	Spool *spool.Spool
	// MaxUnpackDepth is how deep images and archives in images are
	// unpacked, from 1 to MaxUnpackDepthLimit; 0 means
	// DefaultMaxUnpackDepth. Deeper ones are scanned as a whole and
	// reported as skipped.
	MaxUnpackDepth int
}

// Progress is reported while a scan runs.
type Progress struct {
	Platform    string
	Layer       int // 1-based
	Layers      int
	FilesQueued int
}

// layerResult is the engine result for one layer, independent of the image
// it belongs to.
type layerResult struct {
	meta *extract.Layer
	mu   sync.Mutex
	hits []hit
	// limited holds files the engine could not scan completely.
	limited []extract.Skipped
	// images holds files that are filesystem or disk images: scanned as a
	// whole, but not file by file.
	images []extract.Skipped
	// unpacked counts the files queued from unpacked images.
	unpacked int
}

// limitSignaturePrefix marks clamd results for files that exceeded one of
// its scan limits (with AlertExceedsMax). They are not malware findings, but
// the files were not fully scanned.
const limitSignaturePrefix = "Heuristics.Limits.Exceeded"

// encryptedSignaturePrefix marks clamd results for encrypted archives and
// documents (with AlertEncrypted): clamd could not look into them, so their
// content was not scanned. Without AlertEncrypted clamd answers OK.
const encryptedSignaturePrefix = "Heuristics.Encrypted"

type hit struct {
	path, signature, sha256 string
	// outer is the image the file was unpacked from, if any.
	outer string
}

// zipTailMax is how many bytes from the end of a streamed zip archive are
// kept to read its central directory.
const zipTailMax = 4 << 20

// tailBuffer keeps the last max bytes written to it, in a ring.
type tailBuffer struct {
	max  int
	buf  []byte
	pos  int // where the next byte goes
	full bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if t.buf == nil {
		t.buf = make([]byte, t.max)
	}
	if len(p) > t.max {
		p = p[len(p)-t.max:]
	}
	for len(p) > 0 {
		c := copy(t.buf[t.pos:], p)
		p = p[c:]
		if t.pos += c; t.pos == t.max {
			t.pos, t.full = 0, true
		}
	}
	return n, nil
}

// bytes returns the bytes kept, oldest first.
func (t *tailBuffer) bytes() []byte {
	if !t.full {
		return t.buf[:t.pos]
	}
	return append(append([]byte(nil), t.buf[t.pos:]...), t.buf[:t.pos]...)
}

// bufferLimit is the largest file that is read into memory and queued, so
// that small files are scanned in parallel while the layer is read on.
// Larger files are streamed from the layer straight to one engine session;
// reading the layer waits meanwhile. Memory per scan therefore stays at
// about (Concurrency+1) x bufferLimit, whatever the maximum file size.
const bufferLimit = 4 << 20

type scanJob struct {
	res  *layerResult
	path string
	size int64
	data []byte
	// stream is set instead of data for files above bufferLimit. The worker
	// reports on done once it stopped reading from it.
	stream io.Reader
	done   chan error
	// image is the format if the file is a filesystem or disk image
	// (extract.DetectImage).
	image string
	// notUnpacked is the format if the file is compressed or an archive in
	// a format clamd does not read and meles did not unpack it
	// (extract.Compression, extract.Archive).
	notUnpacked string
	// skipSig and skipReason report the file as skipped once scanned:
	// clamd cannot see its content and meles does not unpack it
	// (extract.Unsupported).
	skipSig, skipReason string
	// zip is set for a zip archive, whose central directory is checked
	// for methods clamd does not decompress (extract.ZipMethods).
	zip bool
	// outer is the image the file was unpacked from, if any.
	outer string
}

// Option changes a single scan.
type Option func(*source.Options)

// WithKeychain pulls the image with kc instead of the Scanner's keychain,
// e.g. with the pull secrets of the pods that run it.
func WithKeychain(kc authn.Keychain) Option {
	return func(o *source.Options) { o.Keychain = kc }
}

// WithInput reads the image from a local OCI image layout or docker save
// archive; the reference then names the image in it, empty for the only one.
func WithInput(path string) Option {
	return func(o *source.Options) { o.Input = path }
}

// WithInsecure allows a plain HTTP registry for this scan.
func WithInsecure() Option {
	return func(o *source.Options) { o.Insecure = true }
}

// WithAllowPrivate lets this scan use private addresses for host (see
// source.Network), e.g. the registry of the Harbor that asked for it.
func WithAllowPrivate(host string) Option {
	return func(o *source.Options) {
		o.Network.AllowPrivate = append(append([]string(nil), o.Network.AllowPrivate...), host)
	}
}

// Scan scans the platforms of ref selected by platforms. Progress is
// optional. An error means the image was not fully scanned; it must never be
// treated as clean.
func (s *Scanner) Scan(ctx context.Context, ref string, platforms source.PlatformFilter, progress func(Progress), opts ...Option) (*Report, error) {
	log := s.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	started := time.Now()

	version, err := s.Engine.Version(ctx)
	if err != nil {
		return nil, &EngineError{fmt.Errorf("engine version: %w", err)}
	}
	so := s.Source
	so.Platforms = platforms
	for _, o := range opts {
		o(&so)
	}
	img, err := source.Fetch(ctx, ref, so)
	if err != nil {
		return nil, err
	}
	defer img.Close()

	rep := &Report{
		Ref:       img.Ref,
		Input:     img.Input,
		Digest:    img.Digest,
		Engine:    version,
		Platform:  platforms.String(),
		StartedAt: started,
	}

	workers := max(s.Concurrency, 1)
	jobs := make(chan scanJob, workers)
	g, gctx := errgroup.WithContext(ctx)

	type platformLayers struct {
		results []*layerResult
		layers  []LayerReport
		config  *layerResult
		cfgRep  ConfigReport
	}
	plats := make([]platformLayers, len(img.Platforms))
	fresh := map[string]*layerResult{} // layers scanned by this run, by cache key

	g.Go(func() error {
		defer close(jobs)
		for pi, p := range img.Platforms {
			layers, err := p.Image.Layers()
			if err != nil {
				return fmt.Errorf("%s: list layers: %w", p.Platform, err)
			}
			cf, cfgRep, cfgRes, err := s.scanConfig(gctx, p.Image, version, fresh, jobs)
			if err != nil {
				return fmt.Errorf("%s: config: %w", p.Platform, err)
			}
			plats[pi].config, plats[pi].cfgRep = cfgRes, cfgRep
			createdBy := history(cf)
			// The config of an OCI artifact such as a Helm chart has no
			// rootfs.diff_ids: its layers are identified by the blob digest,
			// which is verified when the layer is read.
			withDiffIDs := len(cf.RootFS.DiffIDs) > 0
			plats[pi].results = make([]*layerResult, len(layers))
			plats[pi].layers = make([]LayerReport, len(layers))
			for li, l := range layers {
				digest, err := l.Digest()
				if err != nil {
					return fmt.Errorf("%s: layer %d digest: %w", p.Platform, li+1, err)
				}
				lr := LayerReport{Index: li + 1, Digest: digest.String()}
				var diffID v1.Hash
				if withDiffIDs {
					if diffID, err = l.DiffID(); err != nil {
						return fmt.Errorf("%s: layer %d diffID: %w", p.Platform, li+1, err)
					}
					lr.DiffID = diffID.String()
				}
				if li < len(createdBy) {
					lr.CreatedBy = createdBy[li]
				}
				mt, err := l.MediaType()
				if err != nil {
					return fmt.Errorf("%s: layer %d media type: %w", p.Platform, li+1, err)
				}
				tar := isTar(mt)
				// The key includes the blob digest: the diffID comes from the
				// image config and is only trusted once the layer was read
				// and verified against it. A blob that is no tar archive is
				// read as one file, or fails if its media type says tar, so
				// the same blob may give two results.
				key := cacheKey(lr.Digest, lr.DiffID, tar, version, s.Limits, s.maxUnpackDepth())
				res, cached := s.Cache.get(key)
				if !cached {
					res, cached = fresh[key]
				}
				if !cached {
					if progress != nil {
						progress(Progress{Platform: p.Platform, Layer: li + 1, Layers: len(layers)})
					}
					res = &layerResult{}
					if err := s.walkLayer(gctx, l, diffID, tar, res, jobs); err != nil {
						return fmt.Errorf("%s: layer %d (%s): %w", p.Platform, li+1, cmp.Or(lr.DiffID, lr.Digest), err)
					}
					fresh[key] = res
					log.Debug("layer read", "platform", p.Platform, "layer", li+1, "files", res.meta.Files)
				}
				lr.Cached = cached
				lr.Files = res.meta.Files + res.unpacked
				lr.Bytes = res.meta.Bytes
				plats[pi].results[li] = res
				plats[pi].layers[li] = lr
			}
		}
		return nil
	})

	for range workers {
		g.Go(func() error {
			var sess engine.Session
			defer func() {
				if sess != nil {
					sess.Close()
				}
			}()
			for j := range jobs {
				err := s.scanFile(gctx, &sess, j)
				if j.done != nil {
					j.done <- err
					// An image that cannot be read while a worker streams
					// a file of it: the producer reports the image as
					// skipped, the scan goes on.
					var ue *errUnpack
					if errors.As(err, &ue) {
						continue
					}
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}
	for key, res := range fresh {
		// Files the engine could not scan may be scanned after a change of
		// its limits, which is not part of the key.
		if len(res.limited) == 0 {
			s.Cache.put(key, res)
		}
	}

	for pi, p := range img.Platforms {
		rep.Platforms = append(rep.Platforms, buildPlatformReport(p, plats[pi].cfgRep, plats[pi].config, plats[pi].layers, plats[pi].results))
	}
	rep.Complete = len(rep.Skipped()) == 0
	rep.FinishedAt = time.Now()
	return rep, nil
}

// byteCounter counts the bytes written to it.
type byteCounter int64

func (c *byteCounter) Write(p []byte) (int, error) {
	*c += byteCounter(len(p))
	return len(p), nil
}

// scanFile scans one queued file on *sess, opening the session first if
// needed, and records the result in the file's layer.
func (s *Scanner) scanFile(ctx context.Context, sess *engine.Session, j scanJob) error {
	if *sess == nil {
		var err error
		if *sess, err = s.Engine.Open(ctx); err != nil {
			return &EngineError{err}
		}
	}
	// The hash of flagged and skipped files lets ignore rules name exactly
	// that content. Streamed files are hashed and counted while they are
	// read: the size of a layer that is no archive is not known before.
	var r io.Reader
	streamHash := sha256.New()
	var streamed byteCounter
	// The last bytes of a streamed zip archive hold its central directory.
	zipTail := &tailBuffer{max: zipTailMax}
	if j.stream != nil {
		w := io.MultiWriter(streamHash, &streamed)
		if j.zip {
			w = io.MultiWriter(streamHash, &streamed, zipTail)
		}
		r = io.TeeReader(j.stream, w)
	} else {
		r = bytes.NewReader(j.data)
	}
	// sum and size are only valid once sum read the rest of the file.
	sum := func() (string, error) {
		if j.stream == nil {
			h := sha256.Sum256(j.data)
			return hex.EncodeToString(h[:]), nil
		}
		// Read what the engine left, e.g. after refusing the stream.
		if _, err := io.Copy(io.Discard, r); err != nil {
			return "", fmt.Errorf("read %s: %w", j.path, err)
		}
		return hex.EncodeToString(streamHash.Sum(nil)), nil
	}
	size := func() int64 {
		if j.size < 0 {
			return int64(streamed)
		}
		return j.size
	}
	er := &errReader{r: r}
	r = er
	sig, err := (*sess).Scan(ctx, r)
	cutOff := errors.Is(er.err, extract.ErrMaxFileSize)
	tooLarge := errors.Is(err, engine.ErrTooLarge)
	if cutOff || tooLarge {
		// The stream was cut off, or the engine refused it and dropped the
		// session: the next file gets a new one.
		(*sess).Close()
		*sess = nil
	}
	if cutOff {
		// The content of a layer that is no archive is over MaxFileSize;
		// extract.Blob reports it as skipped.
		return nil
	}
	if tooLarge {
		// Not scanned, like a file above MaxFileSize.
		h, err := sum()
		if errors.Is(err, extract.ErrMaxFileSize) {
			// Reported by extract.Blob, as above.
			return nil
		}
		if err != nil {
			return err
		}
		j.res.mu.Lock()
		j.res.limited = append(j.res.limited, extract.Skipped{Path: j.path, Size: size(), Reason: "refused by the engine as too large (clamd: StreamMaxLength below --max-file-size)", Signature: extract.SigEngineTooBig, SHA256: h})
		j.res.mu.Unlock()
		return nil
	}
	if err != nil {
		var ue *errUnpack
		if errors.As(er.err, &ue) {
			// The stream broke off: the session is in an unknown state.
			(*sess).Close()
			*sess = nil
			return er.err
		}
		if er.err == nil && ctx.Err() == nil {
			err = &EngineError{err}
		}
		return fmt.Errorf("scan %s: %w", j.path, err)
	}
	if sig == "" && j.image == "" && j.notUnpacked == "" && j.skipSig == "" && !j.zip {
		return nil
	}
	h, err := sum()
	if errors.Is(err, extract.ErrMaxFileSize) {
		// The rest of a layer that is no archive is over MaxFileSize:
		// extract.Blob reports it as skipped.
		return nil
	}
	if err != nil {
		return err
	}
	j.res.mu.Lock()
	defer j.res.mu.Unlock()
	if j.image != "" {
		// clamd scanned the raw bytes, which finds what is stored
		// uncompressed, but not the files in it one by one.
		j.res.images = append(j.res.images, extract.ImageSkipped(j.path, j.image, size(), h))
	}
	if j.skipSig != "" {
		j.res.images = append(j.res.images, extract.Skipped{Path: j.path, Size: size(), Reason: j.skipReason, Signature: j.skipSig, SHA256: h})
	}
	if j.zip {
		tail := j.data
		if tail == nil {
			tail = zipTail.bytes()
		}
		if reason := extract.ZipMethods(tail, size()); reason != "" {
			j.res.images = append(j.res.images, extract.Skipped{Path: j.path, Size: size(), Reason: reason, Signature: extract.SigZipMethod, SHA256: h})
		}
	}
	if j.notUnpacked != "" {
		j.res.images = append(j.res.images, streamSkipped(j.path, j.notUnpacked, size(), h,
			fmt.Sprintf("not unpacked (more than %d levels deep, or unpacking turned off)", s.maxUnpackDepth())))
	}
	if sig == "" {
		return nil
	}
	switch {
	case strings.HasPrefix(sig, limitSignaturePrefix):
		j.res.limited = append(j.res.limited, extract.Skipped{Path: j.path, Size: size(), Reason: "engine limit exceeded (" + sig + ")", Signature: sig, SHA256: h})
	case strings.HasPrefix(sig, encryptedSignaturePrefix):
		j.res.limited = append(j.res.limited, extract.Skipped{Path: j.path, Size: size(), Reason: "encrypted, its content could not be scanned (" + sig + ")", Signature: sig, SHA256: h})
	default:
		j.res.hits = append(j.res.hits, hit{j.path, sig, h, j.outer})
	}
	return nil
}

// scanConfig queues the config blob of img as one file at
// extract.ConfigPath, unless a result for it is cached, and parses it if
// it is an image config. The config of an OCI artifact may hold anything,
// so it is scanned but not parsed: it then has no history and no diffIDs.
func (s *Scanner) scanConfig(ctx context.Context, img v1.Image, version engine.Version, fresh map[string]*layerResult, jobs chan<- scanJob) (*v1.ConfigFile, ConfigReport, *layerResult, error) {
	m, err := img.Manifest()
	if err != nil {
		return nil, ConfigReport{}, nil, fmt.Errorf("read manifest: %w", err)
	}
	desc := m.Config
	rep := ConfigReport{Digest: desc.Digest.String(), MediaType: string(desc.MediaType)}
	if desc.Digest.Algorithm != "sha256" {
		return nil, rep, nil, fmt.Errorf("unsupported digest algorithm %q", desc.Digest.Algorithm)
	}
	// The declared size is checked before the config is read into memory.
	if s.Limits.MaxLayerSize > 0 && desc.Size > s.Limits.MaxLayerSize {
		return nil, rep, nil, fmt.Errorf("larger than %d bytes: %w", s.Limits.MaxLayerSize, extract.ErrLimitExceeded)
	}
	key := cacheKey(rep.Digest, "config", false, version, s.Limits, s.maxUnpackDepth())
	res, cached := s.Cache.get(key)
	if !cached {
		res, cached = fresh[key]
	}
	var raw []byte
	if !cached || isImageConfig(desc.MediaType) {
		if raw, err = readConfig(img, desc, s.Limits); err != nil {
			return nil, rep, nil, err
		}
	}
	if !cached {
		res = &layerResult{}
		if raw == nil {
			// Over the maximum file size: skipped without reading it.
			res.meta = &extract.Layer{Skipped: []extract.Skipped{{Path: extract.ConfigPath, Size: desc.Size,
				Reason: fmt.Sprintf("larger than max file size (%d bytes)", s.Limits.MaxFileSize), Signature: extract.SigMaxFileSize,
				// The config is stored uncompressed: its digest is the
				// hash of its content.
				SHA256: desc.Digest.Hex}}}
		} else if res.meta, err = extract.Blob(bytes.NewReader(raw), extract.ConfigPath, s.Limits, s.queueFiles(ctx, res, jobs, nil)); err != nil {
			return nil, rep, nil, err
		}
		fresh[key] = res
	}
	rep.Cached = cached
	rep.Bytes = desc.Size
	cf := &v1.ConfigFile{}
	if isImageConfig(desc.MediaType) {
		if raw == nil {
			return nil, rep, nil, fmt.Errorf("image config larger than max file size (%d bytes)", s.Limits.MaxFileSize)
		}
		if cf, err = v1.ParseConfigFile(bytes.NewReader(raw)); err != nil {
			return nil, rep, nil, fmt.Errorf("parse: %w", err)
		}
	}
	return cf, rep, res, nil
}

// readConfig reads the config blob of img and verifies it against desc. It
// returns nil if the blob is larger than the maximum file size.
func readConfig(img v1.Image, desc v1.Descriptor, lim extract.Limits) ([]byte, error) {
	if lim.MaxFileSize > 0 && desc.Size > lim.MaxFileSize {
		return nil, nil
	}
	raw, err := img.RawConfigFile()
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if int64(len(raw)) != desc.Size {
		return nil, fmt.Errorf("size %d does not match the manifest (%d)", len(raw), desc.Size)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != desc.Digest.Hex {
		return nil, fmt.Errorf("content does not match digest %s", desc.Digest)
	}
	return raw, nil
}

// isImageConfig reports whether a config of media type mt is an image
// config (OCI or Docker) and is parsed. An empty media type is taken as
// one, as by container runtimes.
func isImageConfig(mt types.MediaType) bool {
	return mt == "" || mt == types.OCIConfigJSON || mt == types.DockerConfigJSON
}

// blobImage returns the format of the layer content in r, which is no tar
// archive, if it is an image to unpack, else "". It only peeks.
func (s *Scanner) blobImage(r *bufio.Reader) string {
	if s.Spool == nil {
		return ""
	}
	head, _ := r.Peek(extract.DetectPeek)
	if f := extract.DetectImage(head); s.unpackable(f) {
		return f
	}
	return ""
}

// walkLayer reads layer l and queues its files: as a tar archive if tar is
// set or its content starts with a tar header, else as one file. It returns once all files
// are queued, not when they are scanned (except streamed large files). It reads the layer to the end, so
// that the blob digest is verified, and checks the uncompressed content
// against diffID from the image config, unless diffID is the zero Hash
// because the config has none.
func (s *Scanner) walkLayer(ctx context.Context, l v1.Layer, diffID v1.Hash, tar bool, res *layerResult, jobs chan<- scanJob) error {
	withDiffID := diffID != v1.Hash{}
	if withDiffID && diffID.Algorithm != "sha256" {
		return fmt.Errorf("unsupported diffID algorithm %q", diffID.Algorithm)
	}
	rc, err := l.Uncompressed()
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer rc.Close()
	h := sha256.New()
	r := bufio.NewReaderSize(io.TeeReader(rc, h), extract.DetectPeek)
	tar = tar || extract.StartsWithTar(r)
	queue := s.queueFiles(ctx, res, jobs, nil)
	var meta *extract.Layer
	switch {
	case tar:
		meta, err = extract.WalkLarge(r, s.Limits, queue, s.unpackLarge(ctx, res, jobs))
	case s.blobImage(r) != "":
		// An image layer, such as an OS image, is unpacked whatever its
		// size: its files are scanned one by one.
		cr := &countReader{r: r}
		if err = s.unpack(ctx, res, jobs, nil, extract.BlobPath, s.blobImage(r), cr); err == nil {
			meta = extract.BlobLayer(cr.n)
		}
	default:
		meta, err = extract.Blob(r, extract.BlobPath, s.Limits, queue)
	}
	if err != nil {
		return err
	}
	// Walk and Blob read to the end, so go-containerregistry has verified
	// the blob digest at EOF.
	if got := hex.EncodeToString(h.Sum(nil)); withDiffID && got != diffID.Hex {
		return fmt.Errorf("content does not match diffID (got sha256:%s)", got)
	}
	res.meta = meta
	return nil
}

// queueFiles returns a function that queues a file of res for the workers.
// A file above bufferLimit is streamed: the function then returns once the
// worker has read it. in is the image the files were unpacked from, nil
// for files of the layer. An image among them is unpacked if the Scanner
// has a spool, up to MaxUnpackDepth.
func (s *Scanner) queueFiles(ctx context.Context, res *layerResult, jobs chan<- scanJob, in *imageWalk) func(extract.File) error {
	nest := in == nil || in.depth < s.maxUnpackDepth()
	return func(f extract.File) error {
		job := scanJob{res: res, path: f.Path, size: f.Size, outer: f.Outer}
		if f.Size > bufferLimit {
			br := bufio.NewReaderSize(f.Content, extract.DetectPeek)
			// A short peek (a smaller file or a read error) is looked at
			// as far as it goes; the error comes back when it is read.
			head, _ := br.Peek(extract.DetectPeek)
			if format := s.classify(&job, head, nest); format != "" {
				return s.unpack(ctx, res, jobs, in, f.Path, format, br)
			}
			job.stream, job.done = br, make(chan error, 1)
		} else {
			// A file of unknown size (-1) is only read into memory if it
			// ends within bufferLimit.
			data, err := io.ReadAll(io.LimitReader(f.Content, bufferLimit+1))
			if err != nil {
				return fmt.Errorf("read %s: %w", f.Path, err)
			}
			rest := io.MultiReader(bytes.NewReader(data), f.Content)
			if format := s.classify(&job, data[:min(len(data), extract.DetectPeek)], nest); format != "" {
				return s.unpack(ctx, res, jobs, in, f.Path, format, rest)
			}
			if len(data) > bufferLimit {
				job.stream, job.done = rest, make(chan error, 1)
			} else {
				job.data, job.size = data, int64(len(data))
			}
		}
		select {
		case jobs <- job:
		case <-ctx.Done():
			return ctx.Err()
		}
		if job.done == nil {
			return nil
		}
		// The worker reads from the layer: wait until it is done. It always
		// answers, and quickly once ctx is cancelled.
		return <-job.done
	}
}

// classify looks at head, the start of the file of job, and returns the
// format to unpack it as: an image (extract.DetectImage), a compression
// (extract.Compression) or an archive (extract.Archive) clamd does not
// read, if the Scanner unpacks it and
// nest allows it. Otherwise it returns "" and marks job, so that the file
// is reported as skipped once scanned as a whole.
func (s *Scanner) classify(job *scanJob, head []byte, nest bool) string {
	if job.image = extract.DetectImage(head); job.image != "" {
		if nest && s.unpackable(job.image) {
			return job.image
		}
		return ""
	}
	c := extract.Compression(head)
	if c == "" {
		c = extract.Archive(head)
	}
	if c != "" {
		if nest && s.Spool != nil {
			return c
		}
		job.notUnpacked = c
		return ""
	}
	job.skipSig, job.skipReason = extract.Unsupported(head)
	job.zip = extract.IsZip(head)
	return ""
}

// unpackLarge is the hook of extract.WalkLarge: it unpacks an image or a
// compressed file over the maximum file size, whose files may each be
// small enough.
func (s *Scanner) unpackLarge(ctx context.Context, res *layerResult, jobs chan<- scanJob) func(extract.File) (bool, error) {
	if s.Spool == nil {
		return nil
	}
	return func(f extract.File) (bool, error) {
		br, ok := f.Content.(*bufio.Reader)
		if !ok {
			return false, nil
		}
		head, _ := br.Peek(extract.DetectPeek)
		format := s.classify(&scanJob{}, head, true)
		if format == "" {
			return false, nil
		}
		return true, s.unpack(ctx, res, jobs, nil, f.Path, format, br)
	}
}

func buildPlatformReport(p source.PlatformImage, cfgRep ConfigReport, config *layerResult, layers []LayerReport, results []*layerResult) PlatformReport {
	metas := make([]*extract.Layer, len(results))
	for i, r := range results {
		metas[i] = r.meta
	}
	cfgRep.Files = config.meta.Files
	pr := PlatformReport{Platform: p.Platform, Digest: p.Digest, Config: cfgRep, Layers: layers}
	// The config belongs to no layer: its findings have layer 0.
	pr.Files += config.meta.Files
	for _, h := range config.hits {
		f := Finding{Platform: p.Platform, Path: h.path, Signature: h.signature, SHA256: h.sha256, Status: StatusPresent}
		if info, ok := yararules.Lookup(h.signature); ok {
			f.Rule = &info
		}
		pr.Findings = append(pr.Findings, f)
	}
	for _, sk := range slices.Concat(config.meta.Skipped, config.limited, config.images) {
		pr.Skipped = append(pr.Skipped, SkippedFile{Platform: p.Platform, Skipped: sk})
	}
	for i, r := range results {
		pr.Files += r.meta.Files + r.unpacked
		for _, h := range r.hits {
			f := Finding{
				Platform:  p.Platform,
				Layer:     i + 1,
				DiffID:    layers[i].DiffID,
				Path:      h.path,
				Signature: h.signature,
				SHA256:    h.sha256,
				Status:    StatusPresent,
				CreatedBy: layers[i].CreatedBy,
			}
			if info, ok := yararules.Lookup(h.signature); ok {
				f.Rule = &info
			}
			// A file unpacked from an image shares the image's fate.
			if j, how := extract.HiddenBy(cmp.Or(h.outer, h.path), i, metas); j >= 0 {
				f.HiddenByLayer = j + 1
				f.HiddenHow = how
				f.Status = StatusDeleted
				if how == "overwritten" {
					f.Status = StatusOverwritten
				}
			}
			pr.Findings = append(pr.Findings, f)
		}
		for _, sk := range slices.Concat(r.meta.Skipped, r.limited, r.images) {
			pr.Skipped = append(pr.Skipped, SkippedFile{Platform: p.Platform, Layer: i + 1, Skipped: sk})
		}
	}
	sort.Slice(pr.Findings, func(a, b int) bool {
		fa, fb := pr.Findings[a], pr.Findings[b]
		if fa.Layer != fb.Layer {
			return fa.Layer < fb.Layer
		}
		return fa.Path < fb.Path
	})
	return pr
}

// isTar reports whether a layer of media type mt is a tar archive, as are
// image layers (OCI, Docker and containerd) and Helm charts. Such a layer
// fails to scan if it is no tar archive. Other layers, such as in-toto
// attestations, are scanned as one file unless their content is a tar
// archive.
func isTar(mt types.MediaType) bool {
	for _, suffix := range []string{".tar", ".tar+gzip", ".tar+zstd", ".tar.gzip", ".tar.zstd"} {
		if strings.HasSuffix(string(mt), suffix) {
			return true
		}
	}
	return false
}

// history returns the CreatedBy instruction of each non-empty layer.
func history(cf *v1.ConfigFile) []string {
	var out []string
	for _, h := range cf.History {
		if !h.EmptyLayer {
			out = append(out, h.CreatedBy)
		}
	}
	return out
}

package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"path"
	"sort"
	"strings"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/erofs"
	"github.com/diskfs/go-diskfs/filesystem/ext4"
	"github.com/diskfs/go-diskfs/filesystem/fat12"
	"github.com/diskfs/go-diskfs/filesystem/fat16"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
	"github.com/diskfs/go-diskfs/filesystem/squashfs"
	"github.com/diskfs/go-diskfs/partition"

	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/spool"
)

// SigMaxSpoolSize marks an image that did not fit into the spool
// (--max-spool-size): it was not unpacked.
const SigMaxSpoolSize = "meles.Limits.MaxSpoolSize"

// innerSep separates the path of an image from the path of a file in it,
// as in /vm/rootfs.sqsh!/etc/shadow or /vm/disk.img!p1/etc/shadow.
const innerSep = "!"

// bootArea names the bytes of a disk before its first partition (boot
// code, room for boot loaders), as in /vm/disk.img!/(boot area).
const bootArea = "/(boot area)"

// gapAt names bytes of a disk outside all partitions after the first one
// (alignment, free space, the backup GPT), as in
// /vm/disk.img!/(gap at 34603008), the offset of the first byte that is not
// zero.
const gapAt = "/(gap at %d)"

// fsKind returns the reader for a filesystem format of
// extract.DetectImage, or "" if it is not unpacked.
func fsKind(format string) string {
	switch format {
	case "squashfs":
		return "squashfs"
	case "EROFS":
		return "erofs"
	case "ext2", "ext3", "ext4":
		// go-diskfs reads ext4 with metadata checksums only; others are
		// reported as skipped with its error.
		return "ext"
	case "FAT":
		return "fat"
	}
	return ""
}

func isDisk(format string) bool { return format == "GPT disk" || format == "MBR disk" }

// isCpio reports whether format is a cpio archive, such as an initramfs,
// also in a wrapper.
func isCpio(format string) bool { return format == "cpio" || strings.HasPrefix(format, "cpio in ") }

// unpackable reports whether a file of format image is unpacked.
func (s *Scanner) unpackable(image string) bool {
	return s.Spool != nil && (fsKind(image) != "" || isDisk(image) || isCpio(image))
}

// errUnpack wraps an error of the image itself (corrupt, unsupported, over
// a limit), as opposed to one of the scan: the image is then reported as
// skipped instead of failing the scan.
type errUnpack struct{ err error }

func (e *errUnpack) Error() string { return e.err.Error() }
func (e *errUnpack) Unwrap() error { return e.err }

// maxUnpackDepth is how deep images in images are unpacked: an image in a
// layer, and an image in it, such as the root filesystem image in an
// initramfs.
const maxUnpackDepth = 2

// unpack copies the image at p (format as of extract.DetectImage) from r
// into the spool and queues its files as p!/path, or p!pN/path for the
// filesystem in partition N of a disk. parent is the image it is in, nil
// for a file of the layer; images in it are unpacked up to
// maxUnpackDepth, deeper ones are scanned as a whole and reported as
// skipped. It reads r to the end. An image that does not fit into the
// spool, or cannot be read, is reported as skipped; if it is not larger
// than the maximum file size, its raw bytes are scanned too.
func (s *Scanner) unpack(ctx context.Context, res *layerResult, jobs chan<- scanJob, parent *imageWalk, p, format string, r io.Reader) error {
	h := sha256.New()
	cr := &countReader{r: io.TeeReader(r, h)}
	f, err := s.Spool.Copy(cr)
	if errors.Is(err, spool.ErrFull) {
		if _, err := io.Copy(io.Discard, cr); err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		n, sum := cr.n, hex.EncodeToString(h.Sum(nil))
		res.mu.Lock()
		// Not cached: it may fit once other scans freed the spool.
		res.limited = append(res.limited, extract.Skipped{Path: p, Size: n,
			Reason:    fmt.Sprintf("%s image did not fit into the free spool space (--max-spool-size %d bytes): not unpacked, its files were not scanned", format, s.Spool.Max()),
			Signature: SigMaxSpoolSize, SHA256: sum})
		res.mu.Unlock()
		return nil
	}
	if err != nil {
		return fmt.Errorf("unpack %s: %w", p, err)
	}
	defer f.Close()
	sum := hex.EncodeToString(h.Sum(nil))

	w := &imageWalk{s: s, ctx: ctx, res: res, jobs: jobs, outer: p, f: f, b: file.New(f.File, true),
		depth: 1, shared: &unpackShared{layerPath: p}}
	if parent != nil {
		w.depth, w.shared = parent.depth+1, parent.shared
	}
	err = w.walk(format)
	var ue *errUnpack
	if !errors.As(err, &ue) {
		return err
	}
	res.mu.Lock()
	res.images = append(res.images, extract.Skipped{Path: p, Size: f.Size(),
		Reason:    fmt.Sprintf("%s image could not be unpacked (%v): scanned only as a whole, not file by file", format, ue.err),
		Signature: extract.SigFilesystemImage, SHA256: sum})
	res.mu.Unlock()
	return w.queueRaw(p, 0, f.Size())
}

// imageWalk queues the files of one image in the spool.
type imageWalk struct {
	s     *Scanner
	ctx   context.Context
	res   *layerResult
	jobs  chan<- scanJob
	outer string
	f     *spool.File
	b     backend.Storage
	// depth is 1 for an image in a layer, 2 for an image in it.
	depth  int
	shared *unpackShared
}

// unpackShared is what an image in a layer shares with the images in it.
type unpackShared struct {
	// layerPath is the path of the image in the layer, whose status
	// (present, deleted) its files and those of the images in it share.
	layerPath string
	// entries and expanded count over all filesystems of the images, for
	// --max-files and --max-layer-size.
	entries  int
	expanded int64
}

// walk queues the files of the image. Errors of the image are returned as
// *errUnpack, also a panic of the library.
func (w *imageWalk) walk(format string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &errUnpack{fmt.Errorf("%s reader failed: %v", format, r)}
		}
	}()
	if isDisk(format) {
		return w.walkDisk()
	}
	if isCpio(format) {
		return w.walkCpio()
	}
	return w.walkFS(fsKind(format), w.f.Size(), 0, w.outer+innerSep)
}

// walkCpio queues the regular files of all cpio archives of an initramfs
// (extract.WalkCpio) as p!/path.
func (w *imageWalk) walkCpio() error {
	inner := w.s.queueFiles(w.ctx, w.res, w.jobs, w)
	var queued error
	// --max-layer-size also bounds what is decompressed and not scanned
	// (bodies of directories, padding).
	err := extract.WalkCpio(io.NewSectionReader(w.f, 0, w.f.Size()), w.s.Limits.MaxLayerSize, func(e extract.CpioEntry) error {
		if queued = w.ctx.Err(); queued != nil {
			return queued
		}
		if queued = w.countEntry(); queued != nil {
			return queued
		}
		if e.Regular {
			queued = w.queueFile(inner, w.outer+innerSep, e.Name, e.Size, e.Content)
		}
		return queued
	})
	if err != nil && err != queued {
		return &errUnpack{err}
	}
	return err
}

// walkDisk queues the files of each partition's filesystem as pN/path.
// The boot area and a partition without a filesystem meles reads (a boot
// loader, swap) are scanned as a whole; one with a recognised format meles
// does not unpack is reported as skipped. The bytes outside all partitions
// are scanned too: no filesystem shows them, but the image ships them, and
// a process can read them from the disk file.
func (w *imageWalk) walkDisk() error {
	tbl, err := partition.Read(w.b, 512, 512)
	if err != nil {
		if tbl, err = partition.Read(w.b, 4096, 4096); err != nil {
			return &errUnpack{fmt.Errorf("partition table: %w", err)}
		}
	}
	size := w.f.Size()
	var used [][2]int64
	for _, pt := range tbl.GetPartitions() {
		if pt == nil || pt.GetSize() <= 0 {
			continue
		}
		start, n := pt.GetStart(), pt.GetSize()
		if start < 0 || start >= size || n > size-start {
			return &errUnpack{fmt.Errorf("partition %d (%d+%d bytes) lies outside the disk of %d bytes", pt.GetIndex(), start, n, size)}
		}
		used = append(used, [2]int64{start, start + n})
		name := fmt.Sprintf("p%d", pt.GetIndex())
		head := make([]byte, min(int64(extract.DetectPeek), n))
		if _, err := w.f.ReadAt(head, start); err != nil {
			return &errUnpack{fmt.Errorf("%s: %w", name, err)}
		}
		format := extract.DetectImage(head)
		kind := fsKind(format)
		switch {
		case kind != "":
			if err := w.walkFS(kind, n, start, w.outer+innerSep+name); err != nil {
				var ue *errUnpack
				if !errors.As(err, &ue) {
					return err
				}
				// The partition, not the whole disk.
				if err := w.skipPart(name, format, ue.err, start, n); err != nil {
					return err
				}
			}
		case format != "":
			if err := w.skipPart(name, format, errors.New("not unpacked"), start, n); err != nil {
				return err
			}
		default:
			if err := w.queueRaw(w.outer+innerSep+name, start, n); err != nil {
				return err
			}
		}
	}
	return w.queueGaps(used, size)
}

// queueGaps scans the bytes of the disk outside the partitions used (start,
// end; they may overlap), the boot area before the first partition and the
// gaps after it, each from its first to its last byte that is not zero, so
// that alignment and free space cost nothing.
func (w *imageWalk) queueGaps(used [][2]int64, size int64) error {
	sort.Slice(used, func(i, j int) bool { return used[i][0] < used[j][0] })
	var gaps [][2]int64
	pos := int64(0)
	for _, u := range used {
		if u[0] > pos {
			gaps = append(gaps, [2]int64{pos, u[0]})
		}
		pos = max(pos, u[1])
	}
	if pos < size {
		gaps = append(gaps, [2]int64{pos, size})
	}
	for _, g := range gaps {
		start, end, err := w.nonZero(g[0], g[1])
		if err != nil {
			return err
		}
		if start == end {
			continue
		}
		name := fmt.Sprintf(gapAt, start)
		if g[0] == 0 {
			name = bootArea
		}
		if err := w.queueRaw(w.outer+innerSep+name, start, end-start); err != nil {
			return err
		}
	}
	return nil
}

// nonZero returns the span from the first to after the last byte that is
// not zero in the image between start and end; start == end if all are.
func (w *imageWalk) nonZero(start, end int64) (int64, int64, error) {
	buf := make([]byte, min(1<<20, end-start))
	first, last := int64(-1), int64(-1)
	for off := start; off < end; {
		if err := w.ctx.Err(); err != nil {
			return 0, 0, err
		}
		b := buf[:min(int64(len(buf)), end-off)]
		if _, err := w.f.ReadAt(b, off); err != nil {
			return 0, 0, &errUnpack{fmt.Errorf("read %d+%d bytes: %w", off, len(b), err)}
		}
		for i, c := range b {
			if c != 0 {
				if first < 0 {
					first = off + int64(i)
				}
				last = off + int64(i)
			}
		}
		off += int64(len(b))
	}
	if first < 0 {
		return end, end, nil
	}
	return first, last + 1, nil
}

// skipPart reports partition name as skipped and scans its raw bytes.
func (w *imageWalk) skipPart(name, format string, cause error, start, n int64) error {
	p := w.outer + innerSep + name
	sum, err := hashAll(io.NewSectionReader(w.f, start, n))
	if err != nil {
		return &errUnpack{err}
	}
	w.res.mu.Lock()
	w.res.images = append(w.res.images, extract.Skipped{Path: p, Size: n,
		Reason:    fmt.Sprintf("%s in a partition could not be unpacked (%v): scanned only as a whole, not file by file", format, cause),
		Signature: extract.SigFilesystemImage, SHA256: sum})
	w.res.mu.Unlock()
	return w.queueRaw(p, start, n)
}

// queueRaw scans n bytes of the image from start as one file at p, or
// reports them as skipped over the maximum file size.
func (w *imageWalk) queueRaw(p string, start, n int64) error {
	r := io.NewSectionReader(w.f, start, n)
	if w.s.Limits.MaxFileSize > 0 && n > w.s.Limits.MaxFileSize {
		if p == w.outer {
			// The image itself is already reported as skipped.
			return nil
		}
		sum, err := hashAll(r)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		w.res.mu.Lock()
		w.res.limited = append(w.res.limited, extract.Skipped{Path: p, Size: n,
			Reason:    fmt.Sprintf("larger than max file size (%d bytes)", w.s.Limits.MaxFileSize),
			Signature: extract.SigMaxFileSize, SHA256: sum})
		w.res.mu.Unlock()
		return nil
	}
	if p != w.outer {
		w.res.mu.Lock()
		w.res.unpacked++
		w.res.mu.Unlock()
	}
	// Raw bytes share the status of the file of the layer, as the files
	// of the image do, also in an image in an image.
	job := scanJob{res: w.res, path: p, size: n, stream: r, done: make(chan error, 1), outer: w.shared.layerPath}
	select {
	case w.jobs <- job:
	case <-w.ctx.Done():
		return w.ctx.Err()
	}
	return <-job.done
}

// readDirFS is what the go-diskfs filesystems have in common.
type readDirFS interface {
	Open(name string) (iofs.File, error)
	ReadDir(name string) ([]iofs.DirEntry, error)
}

// adaptFS turns a readDirFS into an fs.ReadDirFS for fs.WalkDir.
type adaptFS struct{ fs readDirFS }

func (a adaptFS) Open(name string) (iofs.File, error)          { return a.fs.Open(name) }
func (a adaptFS) ReadDir(name string) ([]iofs.DirEntry, error) { return a.fs.ReadDir(name) }

// openFS opens the filesystem of kind in size bytes of the image from
// start.
func (w *imageWalk) openFS(kind string, size, start int64) (readDirFS, error) {
	switch kind {
	case "squashfs":
		return squashfs.Read(w.b, size, start, 0)
	case "erofs":
		return erofs.Read(w.b, size, start, 0)
	case "ext":
		return ext4.Read(w.b, size, start, 512)
	case "fat":
		boot := make([]byte, 90)
		if _, err := w.f.ReadAt(boot, start); err != nil {
			return nil, err
		}
		switch {
		case string(boot[82:87]) == "FAT32":
			return fat32.Read(w.b, size, start, 512)
		case string(boot[54:59]) == "FAT12":
			return fat12.Read(w.b, size, start, 512)
		default:
			return fat16.Read(w.b, size, start, 512)
		}
	}
	return nil, fmt.Errorf("no reader for %s", kind)
}

// walkFS queues the regular files of the filesystem of kind in size bytes
// from start, with paths below prefix.
func (w *imageWalk) walkFS(kind string, size, start int64, prefix string) error {
	fsys, err := w.openFS(kind, size, start)
	if err != nil {
		return &errUnpack{err}
	}
	inner := w.s.queueFiles(w.ctx, w.res, w.jobs, w)
	return iofs.WalkDir(adaptFS{fsys}, ".", func(name string, d iofs.DirEntry, err error) error {
		if err != nil {
			return &errUnpack{err}
		}
		if err := w.countEntry(); err != nil {
			return err
		}
		// The FAT reader reports the root itself as a file.
		if name == "." || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return &errUnpack{err}
		}
		fh, err := fsys.Open(name)
		if err != nil {
			return &errUnpack{err}
		}
		defer fh.Close()
		return w.queueFile(inner, prefix, name, info.Size(), fh)
	})
}

// countEntry counts an entry of the image against --max-files.
func (w *imageWalk) countEntry() error {
	if w.shared.entries++; w.s.Limits.MaxFiles > 0 && w.shared.entries > w.s.Limits.MaxFiles {
		return &errUnpack{fmt.Errorf("more than %d entries", w.s.Limits.MaxFiles)}
	}
	return nil
}

// queueFile queues the regular file name of n bytes in the image with its
// content at prefix/name, or reports it as skipped over the maximum file
// size. Its size counts against --max-layer-size.
func (w *imageWalk) queueFile(inner func(extract.File) error, prefix, name string, n int64, content io.Reader) error {
	s := w.s
	if n < 0 {
		return &errUnpack{fmt.Errorf("%s: negative size", name)}
	}
	if w.shared.expanded += n; s.Limits.MaxLayerSize > 0 && w.shared.expanded > s.Limits.MaxLayerSize {
		return &errUnpack{fmt.Errorf("files larger than %d bytes together", s.Limits.MaxLayerSize)}
	}
	fp := strings.TrimSuffix(prefix, "/") + path.Join("/", name)
	content = &safeReader{r: content, name: name}
	if s.Limits.MaxFileSize > 0 && n > s.Limits.MaxFileSize {
		sum, err := hashAll(content)
		if err != nil {
			return &errUnpack{err}
		}
		w.res.mu.Lock()
		w.res.limited = append(w.res.limited, extract.Skipped{Path: fp, Size: n,
			Reason:    fmt.Sprintf("larger than max file size (%d bytes)", s.Limits.MaxFileSize),
			Signature: extract.SigMaxFileSize, SHA256: sum})
		w.res.mu.Unlock()
		return nil
	}
	w.res.mu.Lock()
	w.res.unpacked++
	w.res.mu.Unlock()
	// An error reading the image comes back as *errUnpack through
	// safeReader; others (engine, cancel) end the scan.
	return inner(extract.File{Path: fp, Size: n, Content: content, Outer: w.shared.layerPath})
}

// countReader counts the bytes read from it.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func hashAll(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// safeReader turns errors and panics of the image library while a file is
// read into *errUnpack, also when a worker reads it.
type safeReader struct {
	r    io.Reader
	name string
}

func (s *safeReader) Read(p []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, &errUnpack{fmt.Errorf("%s: reader failed: %v", s.name, r)}
		}
	}()
	n, err = s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		var ue *errUnpack
		if !errors.As(err, &ue) {
			err = &errUnpack{fmt.Errorf("%s: %w", s.name, err)}
		}
	}
	return n, err
}

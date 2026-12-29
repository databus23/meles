package scan

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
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

func isAppImage(format string) bool { return format == "AppImage" }

// isCompressed reports whether format is a compression of
// extract.Compression.
func isCompressed(format string) bool { return format == "zstd" || format == "lz4" || format == "lzma" }

// isArchive reports whether format is an archive of extract.Archive. An
// archive goes through the spool like an image: clamd scans it as a whole
// too, which covers what is in no member (the scripts in the header of an
// RPM package, symbol tables), then its members are queued.
func isArchive(format string) bool {
	return format == "ar" || format == "deb" || format == "rpm" || format == "phar"
}

// streamSkipped is the entry for the file at p of a stream format that
// was not unpacked, or not completely, for reason.
func streamSkipped(p, format string, size int64, sum, reason string) extract.Skipped {
	if isCompressed(format) {
		return extract.Skipped{Path: p, Size: size, Signature: extract.SigCompression, SHA256: sum,
			Reason: fmt.Sprintf("%s-compressed file %s: its content was not scanned completely", format, reason)}
	}
	return extract.Skipped{Path: p, Size: size, Signature: extract.SigArchive, SHA256: sum,
		Reason: fmt.Sprintf("%s archive %s: its members were not scanned completely", format, reason)}
}

// isCpio reports whether format is a cpio archive, such as an initramfs,
// also in a wrapper.
func isCpio(format string) bool { return format == "cpio" || strings.HasPrefix(format, "cpio in ") }

// unpackable reports whether a file of format image is unpacked.
func (s *Scanner) unpackable(image string) bool {
	return s.Spool != nil && (fsKind(image) != "" || isDisk(image) || isCpio(image) || isAppImage(image))
}

// errUnpack wraps an error of the image itself (corrupt, unsupported, over
// a limit), as opposed to one of the scan: the image is then reported as
// skipped instead of failing the scan.
type errUnpack struct{ err error }

func (e *errUnpack) Error() string { return e.err.Error() }
func (e *errUnpack) Unwrap() error { return e.err }

// DefaultMaxUnpackDepth is how deep images in images are unpacked unless
// Scanner.MaxUnpackDepth says otherwise: an image in a layer, and an image
// in it, such as the root filesystem image in an initramfs.
const DefaultMaxUnpackDepth = 2

// MaxUnpackDepthLimit is the highest Scanner.MaxUnpackDepth. Installer
// images nest deeper than DefaultMaxUnpackDepth (an ISO with compressed
// archives with ISOs in them); each level adds spool use and scan time.
const MaxUnpackDepthLimit = 16

// maxUnpackDepth is how deep this Scanner unpacks images in images.
func (s *Scanner) maxUnpackDepth() int {
	return cmp.Or(s.MaxUnpackDepth, DefaultMaxUnpackDepth)
}

// unpack copies the image at p (format as of extract.DetectImage) from r
// into the spool and queues its files as p!/path, or p!pN/path for the
// filesystem in partition N of a disk. parent is the image it is in, nil
// for a file of the layer; images in it are unpacked up to
// maxUnpackDepth, deeper ones are scanned as a whole and reported as
// skipped. It reads r to the end. An image that does not fit into the
// spool, or cannot be read, is reported as skipped; if it is not larger
// than the maximum file size, its raw bytes are scanned too.
func (s *Scanner) unpack(ctx context.Context, res *layerResult, jobs chan<- scanJob, parent *imageWalk, p, format string, r io.Reader) error {
	if isCompressed(format) {
		return s.unpackStream(ctx, res, jobs, parent, p, format, r)
	}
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
	if isArchive(format) {
		// Its raw bytes were scanned before its members.
		res.mu.Lock()
		res.images = append(res.images, streamSkipped(p, format, f.Size(), sum, fmt.Sprintf("could not be unpacked (%v)", ue.err)))
		res.mu.Unlock()
		return nil
	}
	res.mu.Lock()
	res.images = append(res.images, extract.Skipped{Path: p, Size: f.Size(),
		Reason:    fmt.Sprintf("%s image could not be unpacked (%v): scanned only as a whole, not file by file", format, ue.err),
		Signature: extract.SigFilesystemImage, SHA256: sum})
	res.mu.Unlock()
	return w.queueRaw(p, 0, f.Size())
}

// unpackStream unpacks the file at p (format as of extract.Compression or
// extract.Archive) from r as a stream and queues its content: the members
// of an archive, the files of a compressed tar archive one by one as
// p!/path, other compressed content as one file p!, which may be an image
// or compressed again (up to Scanner.MaxUnpackDepth).
// It reads r to the end. A file that cannot be decompressed or read
// through (broken, over a limit) is reported as skipped; what was queued
// before is scanned. Its compressed bytes are not scanned: clamd cannot
// read them either.
func (s *Scanner) unpackStream(ctx context.Context, res *layerResult, jobs chan<- scanJob, parent *imageWalk, p, format string, r io.Reader) error {
	h := sha256.New()
	cr := &countReader{r: io.TeeReader(r, h)}
	w := &imageWalk{s: s, ctx: ctx, res: res, jobs: jobs, outer: p, depth: 1, shared: &unpackShared{layerPath: p}}
	if parent != nil {
		w.depth, w.shared = parent.depth+1, parent.shared
	}
	err := w.walkStream(format, cr)
	var ue *errUnpack
	if err != nil && !errors.As(err, &ue) {
		return err
	}
	// The rest, for the hash and so that the layer is read to its end.
	if _, rerr := io.Copy(io.Discard, cr); rerr != nil {
		return fmt.Errorf("read %s: %w", p, rerr)
	}
	if ue == nil {
		return nil
	}
	res.mu.Lock()
	res.images = append(res.images, streamSkipped(p, format, cr.n, hex.EncodeToString(h.Sum(nil)), fmt.Sprintf("could not be unpacked (%v)", ue.err)))
	res.mu.Unlock()
	return nil
}

// walkStream queues the content of r, a file of format (isCompressed or
// isArchive):
// decompressed, the files of the tar archive in it or its content as one
// file; the members of an ar archive. Errors of the content are returned
// as *errUnpack, also a panic of a reader.
func (w *imageWalk) walkStream(format string, r io.Reader) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = &errUnpack{fmt.Errorf("%s reader failed: %v", format, rec)}
		}
	}()
	switch format {
	case "ar", "deb":
		return w.walkAr(format == "deb", r)
	case "rpm":
		return w.walkRpm(r)
	case "phar":
		return w.walkPhar(r)
	}
	name, dr := extract.Decompress(bufio.NewReader(r))
	if dr == nil || name != format {
		return &errUnpack{fmt.Errorf("no %s stream", format)}
	}
	br := bufio.NewReaderSize(&safeReader{r: dr, name: w.outer}, extract.DetectPeek)
	prefix := w.outer + innerSep
	if extract.StartsWithTar(br) {
		return w.walkTar(prefix, br)
	}
	// One file of unknown size: extract.Blob enforces the maximum file size
	// and bounds the decompressed bytes.
	s := w.s
	inner := s.queueFiles(w.ctx, w.res, w.jobs, w)
	var queued error
	lim := extract.Limits{MaxFileSize: s.Limits.MaxFileSize, MaxLayerSize: s.Limits.MaxLayerSize}
	meta, err := extract.Blob(br, prefix, lim, func(f extract.File) error {
		if queued = w.countEntry(); queued != nil {
			return queued
		}
		w.res.mu.Lock()
		w.res.unpacked++
		w.res.mu.Unlock()
		f.Outer = w.shared.layerPath
		// Over a limit, the content fails as *errUnpack, so that the
		// worker streaming it goes on.
		f.Content = &safeReader{r: f.Content, name: w.outer}
		queued = inner(f)
		return queued
	})
	if err != nil {
		return w.contentErr(err, queued)
	}
	w.shared.expanded += meta.Bytes
	w.addSkipped("", meta.Skipped)
	return nil
}

// contentErr returns err of a reader of the content: unchanged if it is
// queued, the last error of the callbacks (an error of the scan, or
// *errUnpack of a limit), else as *errUnpack.
func (w *imageWalk) contentErr(err, queued error) error {
	var ue *errUnpack
	switch {
	case err == queued, errors.As(err, &ue):
		return err
	case w.ctx.Err() != nil:
		return w.ctx.Err()
	}
	return &errUnpack{err}
}

// addSkipped adds the files a reader of extract skipped (over the maximum
// file size, unsupported tar entries, data after an archive), with their
// path below prefix if it is not empty.
func (w *imageWalk) addSkipped(prefix string, skipped []extract.Skipped) {
	w.res.mu.Lock()
	defer w.res.mu.Unlock()
	for _, sk := range skipped {
		sk.Path = prefix + sk.Path
		w.res.limited = append(w.res.limited, sk)
	}
}

// walkTar queues the files of the tar archive br as prefix/path.
func (w *imageWalk) walkTar(prefix string, br *bufio.Reader) error {
	s := w.s
	inner := s.queueFiles(w.ctx, w.res, w.jobs, w)
	var queued error
	lim := extract.Limits{MaxFileSize: s.Limits.MaxFileSize, MaxLayerSize: s.Limits.MaxLayerSize, MaxFiles: s.Limits.MaxFiles}
	meta, err := extract.Walk(br, lim, func(f extract.File) error {
		if queued = w.ctx.Err(); queued != nil {
			return queued
		}
		if queued = w.countEntry(); queued != nil {
			return queued
		}
		queued = w.queueFile(inner, prefix, f.Path, f.Size, f.Content)
		return queued
	})
	if err != nil {
		return w.contentErr(err, queued)
	}
	w.addSkipped(prefix, meta.Skipped)
	return nil
}

// walkRpm queues the regular files of the payload of an RPM package
// (extract.WalkRpm) as p!/path.
func (w *imageWalk) walkRpm(r io.Reader) error {
	inner := w.s.queueFiles(w.ctx, w.res, w.jobs, w)
	var queued error
	// --max-layer-size also bounds what is decompressed and not scanned.
	err := extract.WalkRpm(r, w.s.Limits.MaxLayerSize, func(e extract.CpioEntry) error {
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
	if err != nil {
		return w.contentErr(err, queued)
	}
	return nil
}

// walkPhar queues the files of a PHAR archive (extract.WalkPhar) as
// p!/path.
func (w *imageWalk) walkPhar(r io.Reader) error {
	inner := w.s.queueFiles(w.ctx, w.res, w.jobs, w)
	var queued error
	err := extract.WalkPhar(r, w.s.Limits.MaxLayerSize, func(e extract.Member) error {
		if queued = w.ctx.Err(); queued != nil {
			return queued
		}
		if queued = w.countEntry(); queued != nil {
			return queued
		}
		queued = w.queueFile(inner, w.outer+innerSep, e.Name, e.Size, e.Content)
		return queued
	})
	if err != nil {
		return w.contentErr(err, queued)
	}
	return nil
}

// isDebTar reports whether name is the control or data archive of a
// Debian package, such as data.tar.xz.
func isDebTar(name string) bool {
	return strings.HasPrefix(name, "data.tar") || strings.HasPrefix(name, "control.tar")
}

// walkAr queues the members of the ar archive r as p!/name (extract.WalkAr).
// In a Debian package, the control and data archives are decompressed
// and their files queued one by one as p!/data.tar.xz!/path.
func (w *imageWalk) walkAr(deb bool, r io.Reader) error {
	inner := w.s.queueFiles(w.ctx, w.res, w.jobs, w)
	prefix := w.outer + innerSep
	var queued error
	err := extract.WalkAr(r, func(e extract.Member) error {
		if queued = w.ctx.Err(); queued != nil {
			return queued
		}
		if queued = w.countEntry(); queued != nil {
			return queued
		}
		if deb && isDebTar(e.Name) {
			queued = w.walkDebTar(prefix+"/"+e.Name+innerSep, e.Content)
		} else {
			queued = w.queueFile(inner, prefix, e.Name, e.Size, e.Content)
		}
		return queued
	})
	if err != nil {
		return w.contentErr(err, queued)
	}
	return nil
}

// walkDebTar queues the files of a control or data archive of a Debian
// package, compressed with gzip, xz, zstd, bzip2, lzma or not at all, as
// prefix/path.
func (w *imageWalk) walkDebTar(prefix string, r io.Reader) error {
	br := bufio.NewReaderSize(&safeReader{r: r, name: prefix}, extract.DetectPeek)
	if _, dr := extract.Decompress(br); dr != nil {
		br = bufio.NewReaderSize(&safeReader{r: dr, name: prefix}, extract.DetectPeek)
	}
	if !extract.StartsWithTar(br) {
		return &errUnpack{fmt.Errorf("%s is no tar archive", strings.TrimSuffix(prefix, innerSep))}
	}
	return w.walkTar(prefix, br)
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
	// depth is 1 for an image in a layer, 2 for an image in it, and so on.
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
	if isAppImage(format) {
		return w.walkAppImage()
	}
	if isArchive(format) {
		if err := w.queueRaw(w.outer, 0, w.f.Size()); err != nil {
			return err
		}
		return w.walkStream(format, io.NewSectionReader(w.f, 0, w.f.Size()))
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

// appImageRuntime names the runtime ELF of an AppImage, as in
// /opt/tool.AppImage!/(runtime).
const appImageRuntime = "/(runtime)"

// walkAppImage queues the runtime ELF of an AppImage as one file and the
// files of the squashfs image after it as p!/path. The image starts where
// the ELF ends, as the AppImage runtime computes it: after its section
// header table, its last section or its last segment.
func (w *imageWalk) walkAppImage() error {
	size := w.f.Size()
	ef, err := elf.NewFile(w.f)
	if err != nil {
		return &errUnpack{fmt.Errorf("runtime: %w", err)}
	}
	defer ef.Close()
	end, err := elfEnd(ef, w.f)
	if err != nil {
		return &errUnpack{err}
	}
	if end <= 0 || end >= size {
		return &errUnpack{fmt.Errorf("no squashfs image after the runtime of %d bytes", end)}
	}
	magic := make([]byte, 4)
	if _, err := w.f.ReadAt(magic, end); err != nil || (string(magic) != "hsqs" && string(magic) != "sqsh") {
		return &errUnpack{fmt.Errorf("no squashfs image at offset %d", end)}
	}
	if err := w.queueRaw(w.outer+innerSep+appImageRuntime, 0, end); err != nil {
		return err
	}
	return w.walkFS("squashfs", size-end, end, w.outer+innerSep)
}

// elfEnd returns the offset after the last byte of the ELF file ef in r:
// its section header table, a section or a segment, whichever ends last.
func elfEnd(ef *elf.File, r io.ReaderAt) (int64, error) {
	var shoff, shentsize, shnum int64
	switch ef.Class {
	case elf.ELFCLASS64:
		var h elf.Header64
		if err := binary.Read(io.NewSectionReader(r, 0, int64(binary.Size(h))), ef.ByteOrder, &h); err != nil {
			return 0, fmt.Errorf("runtime header: %w", err)
		}
		shoff, shentsize, shnum = int64(h.Shoff), int64(h.Shentsize), int64(h.Shnum)
	case elf.ELFCLASS32:
		var h elf.Header32
		if err := binary.Read(io.NewSectionReader(r, 0, int64(binary.Size(h))), ef.ByteOrder, &h); err != nil {
			return 0, fmt.Errorf("runtime header: %w", err)
		}
		shoff, shentsize, shnum = int64(h.Shoff), int64(h.Shentsize), int64(h.Shnum)
	default:
		return 0, fmt.Errorf("runtime of ELF class %v", ef.Class)
	}
	end := shoff + shentsize*shnum
	for _, s := range ef.Sections {
		if s.Type != elf.SHT_NOBITS {
			end = max(end, int64(s.Offset+s.FileSize))
		}
	}
	for _, p := range ef.Progs {
		end = max(end, int64(p.Off+p.Filesz))
	}
	return end, nil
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

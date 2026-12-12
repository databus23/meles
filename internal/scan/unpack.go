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

	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/squashfs"

	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/spool"
)

// SigMaxSpoolSize marks an image that did not fit into the spool
// (--max-spool-size): it was not unpacked.
const SigMaxSpoolSize = "meles.Limits.MaxSpoolSize"

// innerSep separates the path of an image from the path of a file in it,
// as in /vm/rootfs.sqsh!/etc/shadow.
const innerSep = "!"

// unpackable reports whether a file of format image is unpacked.
func (s *Scanner) unpackable(image string) bool {
	return s.Spool != nil && image == "squashfs"
}

// errUnpack wraps an error of the image itself (corrupt, unsupported, over
// a limit), as opposed to one of the scan: the image is then reported as
// skipped instead of failing the scan.
type errUnpack struct{ err error }

func (e *errUnpack) Error() string { return e.err.Error() }
func (e *errUnpack) Unwrap() error { return e.err }

// unpack copies the squashfs image at p from r into the spool and queues
// its files as p!/path, at most one level deep: an image in it is reported
// as skipped. It reads r to the end. An image that does not fit into the
// spool, or cannot be read, is reported as skipped; if it is not larger
// than the maximum file size, its raw bytes are scanned too.
func (s *Scanner) unpack(ctx context.Context, res *layerResult, jobs chan<- scanJob, p string, r io.Reader) error {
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
			Reason:    fmt.Sprintf("squashfs image did not fit into the free spool space (--max-spool-size %d bytes): not unpacked, its files were not scanned", s.Spool.Max()),
			Signature: SigMaxSpoolSize, SHA256: sum})
		res.mu.Unlock()
		return nil
	}
	if err != nil {
		return fmt.Errorf("unpack %s: %w", p, err)
	}
	defer f.Close()
	sum := hex.EncodeToString(h.Sum(nil))

	err = s.walkSquashfs(ctx, res, jobs, p, f)
	var ue *errUnpack
	if !errors.As(err, &ue) {
		return err
	}
	res.mu.Lock()
	res.images = append(res.images, extract.Skipped{Path: p, Size: f.Size(),
		Reason:    fmt.Sprintf("squashfs image could not be unpacked (%v): scanned only as a whole, not file by file", ue.err),
		Signature: extract.SigFilesystemImage, SHA256: sum})
	res.mu.Unlock()
	if s.Limits.MaxFileSize > 0 && f.Size() > s.Limits.MaxFileSize {
		return nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("unpack %s: %w", p, err)
	}
	// The raw bytes, as for an image that is not unpacked; the skipped
	// entry is already there.
	job := scanJob{res: res, path: p, size: f.Size(), stream: f, done: make(chan error, 1)}
	select {
	case jobs <- job:
	case <-ctx.Done():
		return ctx.Err()
	}
	return <-job.done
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

// walkSquashfs queues the regular files of the squashfs image in f. Errors
// of the image are returned as *errUnpack, also a panic of the library.
func (s *Scanner) walkSquashfs(ctx context.Context, res *layerResult, jobs chan<- scanJob, p string, f *spool.File) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &errUnpack{fmt.Errorf("squashfs reader failed: %v", r)}
		}
	}()
	fsys, err := squashfs.Read(file.New(f.File, true), f.Size(), 0, 0)
	if err != nil {
		return &errUnpack{err}
	}
	inner := s.queueFiles(ctx, res, jobs, 1)
	var entries int
	var expanded int64
	walkErr := iofs.WalkDir(squashfsFS{fsys}, ".", func(name string, d iofs.DirEntry, err error) error {
		if err != nil {
			return &errUnpack{err}
		}
		if entries++; s.Limits.MaxFiles > 0 && entries > s.Limits.MaxFiles {
			return &errUnpack{fmt.Errorf("more than %d entries", s.Limits.MaxFiles)}
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return &errUnpack{err}
		}
		size := info.Size()
		if size < 0 {
			return &errUnpack{fmt.Errorf("%s: negative size", name)}
		}
		if expanded += size; s.Limits.MaxLayerSize > 0 && expanded > s.Limits.MaxLayerSize {
			return &errUnpack{fmt.Errorf("files larger than %d bytes together", s.Limits.MaxLayerSize)}
		}
		fp := p + innerSep + path.Join("/", name)
		fh, err := fsys.Open(name)
		if err != nil {
			return &errUnpack{err}
		}
		defer fh.Close()
		content := &safeReader{r: fh, name: name}
		if s.Limits.MaxFileSize > 0 && size > s.Limits.MaxFileSize {
			sum, err := hashAll(content)
			if err != nil {
				return &errUnpack{err}
			}
			res.mu.Lock()
			res.limited = append(res.limited, extract.Skipped{Path: fp, Size: size,
				Reason:    fmt.Sprintf("larger than max file size (%d bytes)", s.Limits.MaxFileSize),
				Signature: extract.SigMaxFileSize, SHA256: sum})
			res.mu.Unlock()
			return nil
		}
		res.mu.Lock()
		res.unpacked++
		res.mu.Unlock()
		// An error reading the image comes back as *errUnpack through
		// safeReader; others (engine, cancel) end the scan.
		return inner(extract.File{Path: fp, Size: size, Content: content, Outer: p})
	})
	return walkErr
}

func hashAll(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// safeReader turns errors and panics of the squashfs library while a file
// is read into *errUnpack, also when a worker reads it.
type safeReader struct {
	r    io.Reader
	name string
}

func (s *safeReader) Read(p []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, &errUnpack{fmt.Errorf("%s: squashfs reader failed: %v", s.name, r)}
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

// squashfsFS adapts squashfs.FileSystem to fs.ReadDirFS for fs.WalkDir.
type squashfsFS struct{ fs *squashfs.FileSystem }

func (f squashfsFS) Open(name string) (iofs.File, error)          { return f.fs.Open(name) }
func (f squashfsFS) ReadDir(name string) ([]iofs.DirEntry, error) { return f.fs.ReadDir(name) }

package extract

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	cpioHeaderSize = 110
	cpioTrailer    = "TRAILER!!!"
	// cpioMaxName is the longest name with its NUL the kernel accepts
	// (PATH_MAX).
	cpioMaxName = 4096
)

// CpioEntry is an entry of a cpio archive, as WalkCpio passes it on.
type CpioEntry struct {
	// Name as in the archive, such as usr/bin/sh.
	Name string
	// Regular is set for a regular file. Other entries (directories,
	// links, devices) have no content to scan.
	Regular bool
	// Size and Content of a regular file. Reading Content fails with
	// io.ErrUnexpectedEOF if the archive ends before Size bytes.
	Size    int64
	Content io.Reader
}

// isCpio reports whether head starts like a cpio archive in the newc
// format, with or without checksums: the format of an initramfs.
func isCpio(head []byte) bool { return at(head, 0, "070701") || at(head, 0, "070702") }

// callbackError carries an error of the function of WalkCpio through the
// segments, to be returned unchanged.
type callbackError struct{ err error }

func (e callbackError) Error() string { return e.err.Error() }
func (e callbackError) Unwrap() error { return e.err }

// WalkCpio reads r, an initramfs as the kernel unpacks it: cpio archives
// in the newc format, each possibly compressed with gzip, xz, zstd or
// bzip2, with zero padding between them, as in an early cpio with CPU
// microcode followed by the compressed main archive. It calls fn for every
// entry. A compressed segment is read to the end of r. Anything else is
// an error: data that is no such archive, data after a compressed segment,
// an archive without its trailer or cut off, so that no file is passed
// over. At most max bytes are decompressed (0: no limit), counting
// all of them, also bodies of directories and padding that fn is not
// passed. An error of fn is returned unchanged.
func WalkCpio(r io.Reader, max int64, fn func(CpioEntry) error) error {
	cr := &countingReader{r: r}
	br := bufio.NewReader(cr)
	err := walkCpioSegments(br, func() int64 { return cr.n - int64(br.Buffered()) }, max, true, fn)
	var ce callbackError
	if errors.As(err, &ce) {
		return ce.err
	}
	return err
}

// walkCpioSegments walks the segments of br, whose offset pos returns. A
// compressed segment is only looked into if compressed is set, and at
// most max bytes of it are decompressed.
func walkCpioSegments(br *bufio.Reader, pos func() int64, max int64, compressed bool, fn func(CpioEntry) error) error {
	found := false
	for {
		if err := skipZeros(br); errors.Is(err, io.EOF) {
			if !found {
				return errors.New("no cpio archive")
			}
			return nil
		} else if err != nil {
			return err
		}
		start := pos()
		head, _ := br.Peek(6)
		if isCpio(head) {
			if err := walkCpioArchive(br, fn); err != nil {
				return fmt.Errorf("cpio archive at offset %d: %w", start, err)
			}
			found = true
			continue
		}
		name, dr := decompress(head, br)
		if !compressed || dr == nil {
			return fmt.Errorf("unknown data at offset %d", start)
		}
		dcr := &countingReader{r: dr}
		if max > 0 {
			dcr.r = &maxReader{r: dr, left: max}
		}
		dbr := bufio.NewReader(dcr)
		if err := walkCpioSegments(dbr, func() int64 { return dcr.n - int64(dbr.Buffered()) }, 0, false, fn); err != nil {
			return fmt.Errorf("%s segment at offset %d: %w", name, start, err)
		}
		if _, err := br.Peek(1); !errors.Is(err, io.EOF) {
			return fmt.Errorf("data after the %s segment at offset %d", name, start)
		}
		return nil
	}
}

// skipZeros discards the zero bytes at the start of br. It returns io.EOF
// if nothing else follows.
func skipZeros(br *bufio.Reader) error {
	for {
		b, err := br.Peek(min(br.Size(), max(br.Buffered(), 1)))
		n := 0
		for n < len(b) && b[n] == 0 {
			n++
		}
		if _, derr := br.Discard(n); derr != nil {
			return derr
		}
		if n < len(b) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// walkCpioArchive reads one archive from br up to and with its trailer.
func walkCpioArchive(br *bufio.Reader, fn func(CpioEntry) error) error {
	for {
		var h [cpioHeaderSize]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return fmt.Errorf("header: %w", unexpectedEOF(err))
		}
		if !isCpio(h[:]) {
			return errors.New("invalid header: no newc magic")
		}
		var field [13]uint64
		for i := range field {
			v, err := strconv.ParseUint(string(h[6+8*i:14+8*i]), 16, 32)
			if err != nil {
				return fmt.Errorf("invalid header: %w", err)
			}
			field[i] = v
		}
		mode, size, nameSize := field[1], int64(field[6]), field[11]
		if nameSize == 0 || nameSize > cpioMaxName {
			return fmt.Errorf("name of %d bytes", nameSize)
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(br, name); err != nil {
			return fmt.Errorf("name: %w", unexpectedEOF(err))
		}
		n := string(name[:nameSize-1])
		pad := pad4(cpioHeaderSize + int64(nameSize))
		if n == cpioTrailer {
			// The padding of the trailer may be cut off at the end.
			if _, err := br.Discard(int(pad)); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			return nil
		}
		if _, err := br.Discard(int(pad)); err != nil {
			return fmt.Errorf("%s: %w", n, unexpectedEOF(err))
		}
		content := &exactReader{r: br, n: size}
		e := CpioEntry{Name: n, Regular: mode&0o170000 == 0o100000, Size: size, Content: content}
		if err := fn(e); err != nil {
			return callbackError{err}
		}
		if _, err := io.Copy(io.Discard, content); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		if _, err := br.Discard(int(pad4(size))); err != nil {
			return fmt.Errorf("%s: %w", n, unexpectedEOF(err))
		}
	}
}

// pad4 returns how many bytes pad n to a multiple of 4.
func pad4(n int64) int64 { return (4 - n%4) % 4 }

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// exactReader reads n bytes from r and fails with io.ErrUnexpectedEOF if r
// ends before.
type exactReader struct {
	r io.Reader
	n int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.n <= 0 {
		return 0, io.EOF
	}
	n, err := e.r.Read(p[:min(int64(len(p)), e.n)])
	e.n -= int64(n)
	if errors.Is(err, io.EOF) {
		if e.n > 0 {
			return n, io.ErrUnexpectedEOF
		}
		err = nil
	}
	return n, err
}

// maxReader fails with ErrLimitExceeded once more than left bytes were
// read from r.
type maxReader struct {
	r    io.Reader
	left int64
}

func (m *maxReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if m.left -= int64(n); m.left < 0 {
		return n, fmt.Errorf("decompressed more than the maximum: %w", ErrLimitExceeded)
	}
	return n, err
}

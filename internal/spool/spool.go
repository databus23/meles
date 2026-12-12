// Package spool keeps temporary files for formats that are read with
// random access, such as squashfs images, within a byte budget shared by all
// scans of a process.
package spool

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// ErrFull means that a file did not fit into the budget. The caller reports
// the content as skipped: it was not scanned.
var ErrFull = errors.New("spool budget exceeded")

// Spool hands out temporary files in Dir. The bytes written to its open
// files never exceed Max together. It is safe for concurrent use.
type Spool struct {
	dir string
	max int64

	mu   sync.Mutex
	used int64
}

// New returns a spool in dir (the system's temporary directory if empty)
// holding at most max bytes. It does not touch dir.
func New(dir string, max int64) *Spool {
	if dir == "" {
		dir = os.TempDir()
	}
	return &Spool{dir: dir, max: max}
}

// Dir returns the directory of the spool files.
func (s *Spool) Dir() string { return s.dir }

// Max returns the budget in bytes.
func (s *Spool) Max() int64 { return s.max }

// Used returns the bytes held by open files.
func (s *Spool) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used
}

func (s *Spool) reserve(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.max-s.used {
		return false
	}
	s.used += n
	return true
}

func (s *Spool) release(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used -= n
}

// Copy writes r to a new spool file and returns it, read from its start.
// It fails with ErrFull, before writing more, as soon as the content would
// exceed the budget, and drains nothing more from r then. The file is
// removed on Close.
func (s *Spool) Copy(r io.Reader) (*File, error) {
	f, err := os.CreateTemp(s.dir, "meles-spool-*")
	if err != nil {
		return nil, fmt.Errorf("spool: %w", err)
	}
	sf := &File{File: f, s: s}
	// Remove the name right away where the OS allows it, so that nothing
	// is left behind if the process dies; Close removes it otherwise.
	if os.Remove(f.Name()) == nil {
		sf.removed = true
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if !s.reserve(int64(n)) {
				sf.Close()
				return nil, ErrFull
			}
			sf.size += int64(n)
			if _, err := f.Write(buf[:n]); err != nil {
				sf.Close()
				return nil, fmt.Errorf("spool: %w", err)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			sf.Close()
			return nil, rerr
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		sf.Close()
		return nil, fmt.Errorf("spool: %w", err)
	}
	return sf, nil
}

// File is a spool file. Its bytes count against the budget until Close.
type File struct {
	*os.File
	s       *Spool
	size    int64
	removed bool
	once    sync.Once
}

// Size returns the bytes written.
func (f *File) Size() int64 { return f.size }

// Close closes and removes the file and returns its bytes to the budget.
func (f *File) Close() error {
	var err error
	f.once.Do(func() {
		err = f.File.Close()
		if !f.removed {
			if rerr := os.Remove(f.Name()); rerr != nil && err == nil {
				err = rerr
			}
		}
		f.s.release(f.size)
	})
	return err
}

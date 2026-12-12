package spool

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestCopy(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 1<<20)
	content := strings.Repeat("meles ", 10000)
	f, err := s.Copy(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if f.Size() != int64(len(content)) || s.Used() != int64(len(content)) {
		t.Errorf("size %d, used %d, want %d", f.Size(), s.Used(), len(content))
	}
	got, err := io.ReadAll(f)
	if err != nil || string(got) != content {
		t.Errorf("read back %d bytes, %v", len(got), err)
	}
	// Random access, as squashfs needs it.
	b := make([]byte, 5)
	if _, err := f.ReadAt(b, 6); err != nil || string(b) != "meles" {
		t.Errorf("ReadAt = %q, %v", b, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if s.Used() != 0 {
		t.Errorf("used %d after Close", s.Used())
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("files left in the spool directory: %v", left)
	}
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// A file over the budget fails as soon as it is over, without reading the
// rest, and leaves nothing behind.
func TestCopyFull(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 1<<20)
	held, err := s.Copy(bytes.NewReader(make([]byte, 600<<10)))
	if err != nil {
		t.Fatal(err)
	}
	r := &countingReader{r: bytes.NewReader(make([]byte, 100<<20))}
	if _, err := s.Copy(r); !errors.Is(err, ErrFull) {
		t.Fatalf("err = %v, want ErrFull", err)
	}
	if r.n > 2<<20 {
		t.Errorf("read %d bytes of a file far over the budget", r.n)
	}
	if s.Used() != 600<<10 {
		t.Errorf("used %d, want only the held file", s.Used())
	}
	held.Close()
	// With the budget back, it fits.
	f, err := s.Copy(bytes.NewReader(make([]byte, 1<<20)))
	if err != nil {
		t.Fatalf("exactly the budget: %v", err)
	}
	f.Close()
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("files left in the spool directory: %v", left)
	}
}

// A read error is returned as is, and the file is gone.
func TestCopyReadError(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 1<<20)
	boom := errors.New("layer broken")
	if _, err := s.Copy(io.MultiReader(strings.NewReader("abc"), &errReader{boom})); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if s.Used() != 0 {
		t.Errorf("used %d", s.Used())
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("files left: %v", left)
	}
}

type errReader struct{ err error }

func (e *errReader) Read([]byte) (int, error) { return 0, e.err }

func TestCopyMissingDir(t *testing.T) {
	s := New(t.TempDir()+"/missing", 1<<20)
	if _, err := s.Copy(strings.NewReader("x")); err == nil || errors.Is(err, ErrFull) {
		t.Errorf("err = %v, want an error naming the directory", err)
	}
}

// The budget holds under concurrent use.
func TestCopyConcurrent(t *testing.T) {
	s := New(t.TempDir(), 1<<20)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var files []*File
	for range 20 {
		wg.Go(func() {
			f, err := s.Copy(bytes.NewReader(make([]byte, 100<<10)))
			if err == nil {
				mu.Lock()
				files = append(files, f)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(files) > 10 || s.Used() > s.Max() {
		t.Errorf("%d files of 100K in a 1M budget, used %d", len(files), s.Used())
	}
	for _, f := range files {
		f.Close()
	}
	if s.Used() != 0 {
		t.Errorf("used %d", s.Used())
	}
}

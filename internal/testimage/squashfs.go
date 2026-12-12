package testimage

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"

	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/squashfs"
)

// Squashfs builds a squashfs image (gzip) holding files, keyed by absolute
// path, at runtime, so that no EICAR file lies in the repository.
func Squashfs(files map[string]string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "meles-squashfs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "image.sqsh")
	f, err := os.Create(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fs, err := squashfs.Create(file.New(f, false), 0, 0, 4096)
	if err != nil {
		return nil, fmt.Errorf("squashfs: %w", err)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		rel := path.Clean(n)[1:]
		if d := path.Dir(rel); d != "." {
			if err := fs.Mkdir(d); err != nil {
				return nil, fmt.Errorf("squashfs mkdir %s: %w", d, err)
			}
		}
		w, err := fs.OpenFile(rel, os.O_CREATE|os.O_RDWR)
		if err != nil {
			return nil, fmt.Errorf("squashfs create %s: %w", rel, err)
		}
		if _, err := w.Write([]byte(files[n])); err != nil {
			return nil, fmt.Errorf("squashfs write %s: %w", rel, err)
		}
	}
	if err := fs.Finalize(squashfs.FinalizeOptions{Compression: &squashfs.CompressorGzip{}}); err != nil {
		return nil, fmt.Errorf("squashfs finalize: %w", err)
	}
	return os.ReadFile(p)
}

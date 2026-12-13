package testimage

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem"
	"github.com/diskfs/go-diskfs/filesystem/ext4"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
	"github.com/diskfs/go-diskfs/partition/gpt"
	"github.com/diskfs/go-diskfs/partition/mbr"
)

// Partition is a partition of a test disk: a filesystem with files, or raw
// content.
type Partition struct {
	// FS is "ext4", "fat32" or "" for Raw.
	FS    string
	Files map[string]string
	Raw   string
	// Size in bytes, a multiple of 512.
	Size int64
	// Gap is the number of free bytes before the partition, a multiple of
	// 512.
	Gap int64
}

// Ext4 builds an ext4 filesystem image of size bytes holding files at
// runtime.
func Ext4(files map[string]string, size int64) ([]byte, error) {
	return withFile(size, func(b backend.Storage) error {
		return writeFS(b, "ext4", files, size, 0)
	})
}

// FAT32 builds a FAT32 filesystem image of size bytes holding files at
// runtime.
func FAT32(files map[string]string, size int64) ([]byte, error) {
	return withFile(size, func(b backend.Storage) error {
		return writeFS(b, "fat32", files, size, 0)
	})
}

// Disk builds a disk image with a GPT ("gpt") or MBR ("mbr") partition
// table and parts, which start at 1 MiB, one after another with their Gap
// before each.
func Disk(table string, parts []Partition) ([]byte, error) {
	const start = 1 << 20
	size := int64(start)
	for _, p := range parts {
		size += p.Gap + p.Size
	}
	size += 1 << 20 // room for the backup GPT
	return withFile(size, func(b backend.Storage) error {
		w, err := b.Writable()
		if err != nil {
			return err
		}
		off := int64(start)
		switch table {
		case "gpt":
			t := &gpt.Table{LogicalSectorSize: 512, PhysicalSectorSize: 512, ProtectiveMBR: true}
			for i, p := range parts {
				off += p.Gap
				t.Partitions = append(t.Partitions, &gpt.Partition{Index: i + 1, Start: uint64(off / 512), End: uint64((off+p.Size)/512 - 1), Size: uint64(p.Size), Type: gpt.LinuxFilesystem, Name: fmt.Sprintf("p%d", i+1)})
				off += p.Size
			}
			if err := t.Write(w, size); err != nil {
				return fmt.Errorf("gpt: %w", err)
			}
		case "mbr":
			t := &mbr.Table{LogicalSectorSize: 512, PhysicalSectorSize: 512}
			for i, p := range parts {
				off += p.Gap
				t.Partitions = append(t.Partitions, &mbr.Partition{Index: i + 1, Type: mbr.Linux, Start: uint32(off / 512), Size: uint32(p.Size / 512)})
				off += p.Size
			}
			if err := t.Write(w, size); err != nil {
				return fmt.Errorf("mbr: %w", err)
			}
		default:
			return fmt.Errorf("unknown table %q", table)
		}
		off = start
		for _, p := range parts {
			off += p.Gap
			if p.FS == "" {
				if _, err := w.WriteAt([]byte(p.Raw), off); err != nil {
					return err
				}
			} else if err := writeFS(b, p.FS, p.Files, p.Size, off); err != nil {
				return err
			}
			off += p.Size
		}
		return nil
	})
}

func withFile(size int64, fn func(backend.Storage) error) ([]byte, error) {
	dir, err := os.MkdirTemp("", "meles-disk-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "image")
	f, err := os.Create(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return nil, err
	}
	if err := fn(file.New(f, false)); err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func writeFS(b backend.Storage, kind string, files map[string]string, size, start int64) error {
	var fs filesystem.FileSystem
	var err error
	switch kind {
	case "ext4":
		fs, err = ext4.Create(b, size, start, 512, &ext4.Params{})
	case "fat32":
		fs, err = fat32.Create(b, size, start, 512, "MELES", true)
	default:
		return fmt.Errorf("unknown filesystem %q", kind)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		n = path.Clean(n)
		if kind == "ext4" {
			// The ext4 writer takes fs.ValidPath names.
			n = n[1:]
		}
		if d := path.Dir(n); d != "/" && d != "." {
			if err := fs.Mkdir(d); err != nil {
				return fmt.Errorf("%s mkdir %s: %w", kind, d, err)
			}
		}
		w, err := fs.OpenFile(n, os.O_CREATE|os.O_RDWR)
		if err != nil {
			return fmt.Errorf("%s create %s: %w", kind, n, err)
		}
		if _, err := w.Write([]byte(files[path.Join("/", n)])); err != nil {
			return fmt.Errorf("%s write %s: %w", kind, n, err)
		}
		if err := w.Close(); err != nil {
			return fmt.Errorf("%s close %s: %w", kind, n, err)
		}
	}
	return nil
}

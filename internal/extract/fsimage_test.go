package extract

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// header returns DetectPeek zero bytes with the given bytes put at their
// offsets.
func header(parts map[int]string) []byte {
	b := make([]byte, DetectPeek)
	for off, s := range parts {
		copy(b[off:], s)
	}
	return b
}

func u16(v uint16) string { return string(binary.LittleEndian.AppendUint16(nil, v)) }
func u32(v uint32) string { return string(binary.LittleEndian.AppendUint32(nil, v)) }

// extHeader is an ext superblock with the given compat and incompat
// features.
func extHeader(compat, incompat uint32) map[int]string {
	return map[int]string{
		1024: u32(4096), 1028: u32(16384), 1024 + 24: u32(0),
		1024 + 56: u16(0xef53), 1024 + 76: u32(1),
		1024 + 92: u32(compat), 1024 + 96: u32(incompat),
	}
}

// mbrEntry is a partition table entry.
func mbrEntry(status, typ byte, start, size uint32) string {
	e := make([]byte, 16)
	e[0], e[4] = status, typ
	binary.LittleEndian.PutUint32(e[8:], start)
	binary.LittleEndian.PutUint32(e[12:], size)
	return string(e)
}

func gz(t testing.TB, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func xzc(t *testing.T, b []byte) []byte {
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func zst(t *testing.T, b []byte) []byte {
	e, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	return e.EncodeAll(b, nil)
}

func TestDetectImage(t *testing.T) {
	ext4 := header(extHeader(0x4, 0x40))
	fatBoot := map[int]string{11: u16(512), 54: "FAT16   ", 510: "\x55\xaa"}
	elf := append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 100<<10)...)
	tests := []struct {
		name string
		head []byte
		want string
	}{
		{"squashfs", header(map[int]string{0: "hsqs"}), "squashfs"},
		{"squashfs big endian", header(map[int]string{0: "sqsh"}), "squashfs"},
		{"EROFS", header(map[int]string{1024: u32(0xe0f5e1e2)}), "EROFS"},
		{"cramfs", header(map[int]string{0: u32(0x28cd3d45)}), "cramfs"},
		{"cramfs after padding", header(map[int]string{512: u32(0x28cd3d45)}), "cramfs"},
		{"ext2", header(extHeader(0, 0)), "ext2"},
		{"ext3", header(extHeader(0x4, 0)), "ext3"},
		{"ext4", ext4, "ext4"},
		{"XFS", header(map[int]string{0: "XFSB"}), "XFS"},
		{"btrfs", header(map[int]string{0x10040: "_BHRfS_M"}), "btrfs"},
		{"ReiserFS", header(map[int]string{0x10034: "ReIsEr2Fs"}), "ReiserFS"},
		{"ReiserFS 3.5", header(map[int]string{0x2034: "ReIsErFs"}), "ReiserFS"},
		{"NTFS", header(map[int]string{3: "NTFS    ", 510: "\x55\xaa"}), "NTFS"},
		{"FAT16", header(fatBoot), "FAT"},
		{"FAT32", header(map[int]string{11: u16(4096), 82: "FAT32   ", 510: "\x55\xaa"}), "FAT"},
		{"qcow2", header(map[int]string{0: "QFI\xfb"}), "qcow2"},
		{"VMDK", header(map[int]string{0: "KDMV"}), "VMDK"},
		{"VHDX", header(map[int]string{0: "vhdxfile"}), "VHDX"},
		{"VHD", header(map[int]string{0: "conectix"}), "VHD"},
		{"VDI", header(map[int]string{64: u32(0xbeda107f)}), "VDI"},
		{"Android sparse", header(map[int]string{0: u32(0xed26ff3a)}), "Android sparse"},
		{"GPT", header(map[int]string{446: mbrEntry(0, 0xee, 1, 1000), 510: "\x55\xaa", 512: "EFI PART"}), "GPT disk"},
		{"GPT with 4 KiB sectors", header(map[int]string{4096: "EFI PART"}), "GPT disk"},
		{"MBR", header(map[int]string{446: mbrEntry(0x80, 0x83, 2048, 32768), 510: "\x55\xaa"}), "MBR disk"},
		{"cpio", header(map[int]string{0: "070701"}), "cpio"},
		{"cpio with checksums", header(map[int]string{0: "070702"}), "cpio"},
		{"cpio in xz", xzc(t, header(map[int]string{0: "070701"})), "cpio in xz"},
		{"ext4 in gzip", gz(t, ext4), "ext4 in gzip"},
		{"ext4 in xz", xzc(t, ext4), "ext4 in xz"},
		{"ext4 in zstd", zst(t, ext4), "ext4 in zstd"},

		// clamd reads ISO 9660 itself, also with a partition table.
		{"ISO", header(map[int]string{32769: "CD001"}), ""},
		{"isohybrid ISO", header(map[int]string{446: mbrEntry(0x80, 0x17, 0, 0), 510: "\x55\xaa", 32769: "CD001"}), ""},

		// Not images.
		{"empty", nil, ""},
		{"zeros", make([]byte, DetectPeek), ""},
		{"short", []byte("hsq"), ""},
		{"ELF", elf, ""},
		// The old cpio formats, which the kernel does not unpack and clamd
		// reads.
		{"cpio odc", header(map[int]string{0: "070707"}), ""},
		{"text in gzip", gz(t, bytes.Repeat([]byte("hello "), 1000)), ""},
		{"truncated gzip", gz(t, ext4)[:5], ""},
		{"boot signature alone", header(map[int]string{510: "\x55\xaa"}), ""},
		{"MBR with a bad status byte", header(map[int]string{446: mbrEntry(0x12, 0x83, 2048, 32768), 510: "\x55\xaa"}), ""},
		{"MBR with an empty partition", header(map[int]string{446: mbrEntry(0x80, 0x83, 0, 0), 510: "\x55\xaa"}), ""},
		{"ext magic alone", header(map[int]string{1024 + 56: u16(0xef53)}), ""},
		{"ext with a bad block size", header(map[int]string{1024: u32(1), 1028: u32(1), 1024 + 24: u32(40), 1024 + 56: u16(0xef53)}), ""},
		{"FAT string with a bad sector size", header(map[int]string{11: u16(100), 54: "FAT16   ", 510: "\x55\xaa"}), ""},
		{"btrfs magic cut off", header(map[int]string{0x10040: "_BHRfS_M"})[:0x10044], ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DetectImage(tt.head); got != tt.want {
				t.Errorf("DetectImage = %q, want %q", got, tt.want)
			}
		})
	}
}

// A zstd frame with a window over maxWrapperWindow is not decompressed.
func TestDetectImageLargeZstdWindow(t *testing.T) {
	e, err := zstd.NewWriter(nil, zstd.WithWindowSize(128<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	big := append(header(extHeader(0, 0x40)), make([]byte, 200<<20)...)
	frame := e.EncodeAll(big, nil)
	if d, err := zstd.NewReader(nil); err == nil {
		// The frame itself is valid: only the window keeps it closed.
		if _, err := d.DecodeAll(frame, nil); err != nil {
			t.Fatalf("frame does not decode: %v", err)
		}
		d.Close()
	}
	if got := DetectImage(frame[:min(len(frame), DetectPeek)]); got != "" {
		t.Errorf("DetectImage = %q", got)
	}
}

// Arbitrary input never panics, whatever wrapper it claims to be.
func FuzzDetectImage(f *testing.F) {
	for _, h := range [][]byte{
		header(extHeader(0, 0x40)),
		header(map[int]string{446: mbrEntry(0x80, 0x83, 2048, 32768), 510: "\x55\xaa"}),
		{0x1f, 0x8b, 8, 0, 0, 0, 0, 0},
		{0xfd, '7', 'z', 'X', 'Z', 0x00, 0, 0},
		{0x28, 0xb5, 0x2f, 0xfd, 0, 0},
		[]byte("BZh91AY&SY"),
	} {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		DetectImage(b)
	})
}

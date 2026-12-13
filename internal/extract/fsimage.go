package extract

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// SigFilesystemImage marks a file or layer that is a filesystem or disk
// image meles does not unpack. clamd scans its raw bytes, but cannot see
// the files in it: the scan is incomplete.
const SigFilesystemImage = "meles.Unsupported.FilesystemImage"

// DetectPeek is how many bytes from the start of a file DetectImage needs:
// the btrfs and ReiserFS superblocks lie at 64 KiB.
const DetectPeek = 72 << 10

// maxWrapperWindow limits the memory a decompressor of a wrapper may take
// for its dictionary or window. A larger one is not looked into.
const maxWrapperWindow = 64 << 20

// DetectImage returns the name of the filesystem or disk image format that
// head, the start of a file, belongs to, such as "squashfs" or "ext4 in
// gzip", or "" for none. clamd reads none of these formats: it would see
// the image as one opaque file. It reads a cpio archive, but not the
// archives that follow it in an initramfs. ISO 9660 images, which clamd does read,
// are not reported, also with a partition table (isohybrid). An image in a
// gzip, xz, zstd or bzip2 wrapper is found by decompressing its start.
func DetectImage(head []byte) string {
	if f := detectRaw(head); f != "" {
		return f
	}
	wrapper, r := unwrap(head)
	if r == nil {
		return ""
	}
	inner, _ := io.ReadAll(io.LimitReader(r, DetectPeek))
	// A wrapper that cannot be decompressed (cut off by the peek, or over
	// maxWrapperWindow) is looked at as far as it could be.
	if f := detectRaw(inner); f != "" {
		return f + " in " + wrapper
	}
	return ""
}

// unwrap returns a decompressor for head if it starts like one of the
// wrappers.
func unwrap(head []byte) (string, io.Reader) {
	return decompress(head, bytes.NewReader(head))
}

// decompress returns the name of the wrapper and a decompressor of r if
// head, the start of r, starts like one of the wrappers.
func decompress(head []byte, br io.Reader) (string, io.Reader) {
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		if zr, err := gzip.NewReader(br); err == nil {
			return "gzip", zr
		}
	case bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		if xr, err := (xz.ReaderConfig{DictCap: maxWrapperWindow}).NewReader(br); err == nil {
			return "xz", xr
		}
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(maxWrapperWindow), zstd.WithDecoderMaxMemory(maxWrapperWindow))
		if err == nil {
			return "zstd", closingReader{zr}
		}
	case len(head) > 4 && bytes.HasPrefix(head, []byte("BZh")) && head[3] >= '1' && head[3] <= '9':
		return "bzip2", bzip2.NewReader(br)
	}
	return "", nil
}

// closingReader releases a zstd decoder once it returned an error or EOF.
type closingReader struct{ d *zstd.Decoder }

func (c closingReader) Read(p []byte) (int, error) {
	n, err := c.d.Read(p)
	if err != nil {
		c.d.Close()
	}
	return n, err
}

// at reports whether head holds magic at offset off.
func at(head []byte, off int, magic string) bool {
	return len(head) >= off+len(magic) && string(head[off:off+len(magic)]) == magic
}

func le16(head []byte, off int) (uint16, bool) {
	if len(head) < off+2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(head[off:]), true
}

func le32(head []byte, off int) (uint32, bool) {
	if len(head) < off+4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(head[off:]), true
}

// detectRaw recognises the formats by their magic numbers. Two-byte magics
// (ext, MBR) are checked with further fields of their superblock, so that
// arbitrary files rarely match.
func detectRaw(head []byte) string {
	switch {
	case at(head, 32769, "CD001"):
		// ISO 9660, possibly isohybrid with an MBR: clamd reads it.
		return ""
	case at(head, 0, "hsqs"), at(head, 0, "sqsh"):
		return "squashfs"
	case at(head, 1024, "\xe2\xe1\xf5\xe0"):
		return "EROFS"
	case isCpio(head):
		// clamd reads a cpio archive, but not one that follows another,
		// as the compressed main archive of an initramfs does.
		return "cpio"
	case at(head, 0, "\x45\x3d\xcd\x28"), at(head, 0, "\x28\xcd\x3d\x45"),
		at(head, 512, "\x45\x3d\xcd\x28"), at(head, 512, "\x28\xcd\x3d\x45"):
		return "cramfs"
	case at(head, 0, "XFSB"):
		return "XFS"
	case at(head, 0x10040, "_BHRfS_M"):
		return "btrfs"
	case at(head, 0x10034, "ReIsEr"), at(head, 0x2034, "ReIsEr"):
		return "ReiserFS"
	case at(head, 3, "NTFS    "):
		return "NTFS"
	case at(head, 0, "QFI\xfb"):
		return "qcow2"
	case at(head, 0, "KDMV"):
		return "VMDK"
	case at(head, 0, "vhdxfile"):
		return "VHDX"
	case at(head, 0, "conectix"):
		return "VHD"
	case at(head, 64, "\x7f\x10\xda\xbe"):
		return "VDI"
	case at(head, 0, "\x3a\xff\x26\xed"):
		return "Android sparse"
	case at(head, 512, "EFI PART"), at(head, 4096, "EFI PART"):
		return "GPT disk"
	}
	if f := ext(head); f != "" {
		return f
	}
	if fat(head) {
		return "FAT"
	}
	if mbr(head) {
		return "MBR disk"
	}
	return ""
}

// ext recognises an ext2/3/4 superblock at 1024 bytes.
func ext(head []byte) string {
	const sb = 1024
	if m, ok := le16(head, sb+56); !ok || m != 0xef53 {
		return ""
	}
	inodes, _ := le32(head, sb)
	blocks, _ := le32(head, sb+4)
	logBlock, _ := le32(head, sb+24)
	rev, _ := le32(head, sb+76)
	if inodes == 0 || blocks == 0 || logBlock > 6 || rev > 1 {
		return ""
	}
	compat, _ := le32(head, sb+92)
	incompat, _ := le32(head, sb+96)
	switch {
	case incompat&(0x40|0x80|0x200) != 0: // extents, 64bit, flex_bg
		return "ext4"
	case compat&0x4 != 0: // has_journal
		return "ext3"
	}
	return "ext2"
}

// fat recognises a FAT boot sector: the boot signature, a valid sector size
// and the file system type string.
func fat(head []byte) bool {
	if !at(head, 510, "\x55\xaa") {
		return false
	}
	switch bps, _ := le16(head, 11); bps {
	case 512, 1024, 2048, 4096:
	default:
		return false
	}
	return at(head, 54, "FAT12   ") || at(head, 54, "FAT16   ") || at(head, 54, "FAT     ") || at(head, 82, "FAT32   ")
}

// mbr recognises a master boot record with at least one plausible
// partition: the boot signature alone is two bytes, too weak on its own.
func mbr(head []byte) bool {
	if !at(head, 510, "\x55\xaa") {
		return false
	}
	used := 0
	for i := range 4 {
		e := head[446+16*i : 446+16*(i+1)]
		if e[0] != 0x00 && e[0] != 0x80 {
			return false
		}
		if e[4] == 0 {
			continue
		}
		start := binary.LittleEndian.Uint32(e[8:])
		size := binary.LittleEndian.Uint32(e[12:])
		if start == 0 || size == 0 {
			return false
		}
		used++
	}
	return used > 0
}

// ImageSkipped is the entry for a file at path that DetectImage found to be
// an image of format.
func ImageSkipped(path, format string, size int64, sum string) Skipped {
	return Skipped{Path: path, Size: size, Reason: fmt.Sprintf("filesystem or disk image (%s) not unpacked: scanned only as a whole, not file by file", format), Signature: SigFilesystemImage, SHA256: sum}
}

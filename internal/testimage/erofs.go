package testimage

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// erofsImage is an LZ4-compressed EROFS image built by testdata/mkerofs.sh,
// as no Go library writes one. It holds erofsPlaceholder where EROFS puts
// EICAR, so that no EICAR file lies in the repository.
//
//go:embed testdata/erofs.img
var erofsImage []byte

const erofsPlaceholder = "meles:erofs-fixture/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl"

// EROFS returns an EROFS image (LZ4, 4 KiB blocks) holding these files,
// keyed by absolute path:
//
//   - /etc/eicar.com: EICAR, stored inline and uncompressed
//   - /etc/hello.txt: "hello\n"
//   - /usr/lib/big.bin: 3 MiB of "~", EICAR, 2 MiB of "~", LZ4-compressed
//     with a compact index
func EROFS() ([]byte, error) {
	if n := bytes.Count(erofsImage, []byte(erofsPlaceholder)); n != 2 {
		return nil, fmt.Errorf("erofs fixture: %d placeholders, want 2", n)
	}
	img := bytes.ReplaceAll(erofsImage, []byte(erofsPlaceholder), []byte(EICAR()))
	setErofsChecksum(img)
	return img, nil
}

// setErofsChecksum updates the superblock checksum of the 4 KiB-block
// image img, as the inline EICAR lies in the block it covers: Linux's
// crc32c of the bytes from after the checksum field to the end of the
// block, seeded with its state after the magic and a zeroed checksum.
func setErofsChecksum(img []byte) {
	const super, block, seed = 1024, 4096, 0x5045b54a
	sum := ^crc32.Update(^uint32(seed), crc32.MakeTable(crc32.Castagnoli), img[super+8:block])
	binary.LittleEndian.PutUint32(img[super+4:], sum)
}

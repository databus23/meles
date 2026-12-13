package extract

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/movray/meles/internal/testimage"
)

// bzip2Cpio is testimage.Cpio of /etc/hello ("hello\n") in bzip2, which
// the standard library only reads.
const bzip2Cpio = "425a6839314159265359fba3ae4700002d7f804c1808002800fdc0362414000a448400200075094411a0d0068d0c82535232034034340411343d35a7a98499e4dc4103047044b3950edddb22a0932152299b4d957795ef792c61cb846430d6de9b3ba6ef2752830fa342a08fc5dc914e14243ee8eb91c0"

// cpioEntries walks b and lists its entries as "name size content" for
// regular files and "name dir" for directories.
func cpioEntries(b []byte) ([]string, error) {
	var out []string
	err := WalkCpio(bytes.NewReader(b), 0, func(e CpioEntry) error {
		if !e.Regular {
			out = append(out, e.Name+" other")
			return nil
		}
		content, err := io.ReadAll(e.Content)
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %s", e.Name, e.Size, content))
		return nil
	})
	return out, err
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// An initramfs is a sequence of cpio archives, each possibly compressed,
// with zero padding between them, as the kernel unpacks it.
func TestWalkCpio(t *testing.T) {
	early := testimage.Cpio(map[string]string{"/kernel/x86/microcode/GenuineIntel.bin": "ucode"})
	main := testimage.Cpio(map[string]string{"/usr/bin/tool": "binary", "/init": "#!/bin/sh\n"})
	bz2, err := hex.DecodeString(bzip2Cpio)
	if err != nil {
		t.Fatal(err)
	}
	earlyEntries := []string{"kernel other", "kernel/x86 other", "kernel/x86/microcode other", "kernel/x86/microcode/GenuineIntel.bin 5 ucode"}
	mainEntries := []string{"init 10 #!/bin/sh\n", "usr other", "usr/bin other", "usr/bin/tool 6 binary"}

	tests := []struct {
		name    string
		in      []byte
		want    []string
		wantErr string
	}{
		{"one archive", main, mainEntries, ""},
		{"early and xz main", cat(early, make([]byte, 512), xzc(t, main)), append(earlyEntries, mainEntries...), ""},
		{"early and gzip main", cat(early, gz(t, main)), append(earlyEntries, mainEntries...), ""},
		{"early and zstd main", cat(early, zst(t, main)), append(earlyEntries, mainEntries...), ""},
		{"bzip2", bz2, []string{"etc other", "etc/hello 6 hello\n"}, ""},
		{"two archives in one compressed segment", xzc(t, cat(early, main)), append(earlyEntries, mainEntries...), ""},
		{"uncompressed archives one after the other", cat(early, main), append(earlyEntries, mainEntries...), ""},
		{"zero padding at the end", cat(main, make([]byte, 4096)), mainEntries, ""},

		// Anything meles cannot read is an error, never the end.
		{"empty", nil, nil, "no cpio archive"},
		{"zeros only", make([]byte, 1024), nil, "no cpio archive"},
		{"data after the archive", cat(main, []byte("hidden data")), mainEntries, "unknown data at offset"},
		{"data after a compressed segment", cat(early, xzc(t, main), []byte("hidden")), append(earlyEntries, mainEntries...), "xz segment"},
		{"cut off in a file", early[:len(early)-200], earlyEntries[:3], "unexpected EOF"},
		{"no trailer", early[:len(early)-124], earlyEntries, "unexpected EOF"},
		{"bad header", cat([]byte("070701"), bytes.Repeat([]byte("Z"), 104)), nil, "invalid header"},
		{"old binary cpio", cat([]byte{0xc7, 0x71}, make([]byte, 100)), nil, "unknown data at offset 0"},
		{"compressed segment that is no cpio", xz0(t), nil, "xz segment at offset 0: unknown data at offset 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cpioEntries(tt.in)
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
		})
	}
}

// xz0 is a valid xz stream of text that is no cpio archive.
func xz0(t *testing.T) []byte { return xzc(t, []byte(strings.Repeat("no archive ", 100))) }

// An entry whose content the caller does not read is skipped, and an error
// of the caller ends the walk unchanged.
func TestWalkCpioCallback(t *testing.T) {
	in := testimage.Cpio(map[string]string{"/a": "aaaa", "/b": "bbbbbbb", "/c": "c"})
	var names []string
	err := WalkCpio(bytes.NewReader(in), 0, func(e CpioEntry) error {
		names = append(names, e.Name)
		return nil
	})
	if err != nil || fmt.Sprint(names) != "[a b c]" {
		t.Fatalf("names = %v, err = %v", names, err)
	}

	stop := errors.New("stop")
	err = WalkCpio(bytes.NewReader(in), 0, func(e CpioEntry) error {
		if e.Name == "b" {
			return stop
		}
		return nil
	})
	if err != stop {
		t.Errorf("err = %v, want the error of the callback unchanged", err)
	}
}

// A name longer than the kernel accepts is an error, not an allocation of
// its size.
func TestWalkCpioLongName(t *testing.T) {
	h := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", 1, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x7fffffff, 0)
	_, err := cpioEntries([]byte(h))
	if err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("err = %v, want an error on the name size", err)
	}
}

// cpioRaw is a newc entry with a body of size zero bytes, whatever its
// mode: a directory with a body is no regular file, its content is read
// all the same.
func cpioRaw(name string, mode, size int) []byte {
	h := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", 1, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, len(name)+1, 0)
	b := append([]byte(h), name...)
	b = append(b, 0)
	b = append(b, make([]byte, pad4(int64(len(b))))...)
	return append(b, make([]byte, size+int(pad4(int64(size))))...)
}

// Everything WalkCpio decompresses counts against its limit, also what it
// does not pass on: bodies of directories and zero padding, which compress
// to almost nothing. Uncompressed input is as large as it is.
func TestWalkCpioLimit(t *testing.T) {
	trailer := testimage.Cpio(nil)
	main := testimage.Cpio(map[string]string{"/a": "aaaa"})
	tests := []struct {
		name    string
		in      []byte
		wantErr bool
	}{
		{"within the limit", xzc(t, main), false},
		{"directory with a large body", xzc(t, cat(cpioRaw("d", 0o040755, 1<<20), trailer)), true},
		{"zero padding in a compressed segment", xzc(t, cat(main, make([]byte, 1<<20))), true},
		{"uncompressed zero padding", cat(main, make([]byte, 1<<20)), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := WalkCpio(bytes.NewReader(tt.in), 64<<10, func(CpioEntry) error { return nil })
			if tt.wantErr != errors.Is(err, ErrLimitExceeded) {
				t.Errorf("err = %v, want limit exceeded: %v", err, tt.wantErr)
			}
		})
	}
}

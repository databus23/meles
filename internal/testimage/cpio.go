package testimage

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
)

// Cpio returns a cpio archive in the newc format of initramfs images,
// holding files, keyed by absolute path, and their parent directories,
// built in memory so that no EICAR file lies on disk.
func Cpio(files map[string]string) []byte {
	names := make([]string, 0, len(files))
	dirs := map[string]bool{}
	for n := range files {
		names = append(names, n)
		for d := path.Dir(n); d != "/"; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		names = append(names, d)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for i, n := range names {
		mode, content := 0o100644, files[n]
		if dirs[n] {
			mode = 0o040755
		}
		cpioEntry(&buf, i+1, mode, strings.TrimPrefix(n, "/"), content)
	}
	cpioEntry(&buf, 0, 0, "TRAILER!!!", "")
	return buf.Bytes()
}

// cpioEntry writes a newc header, the name and the content, each padded
// to 4 bytes.
func cpioEntry(buf *bytes.Buffer, ino, mode int, name, content string) {
	fmt.Fprintf(buf, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		ino, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name)+1, 0)
	buf.WriteString(name)
	buf.WriteByte(0)
	pad4(buf)
	buf.WriteString(content)
	pad4(buf)
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

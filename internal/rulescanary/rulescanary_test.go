package rulescanary

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPayloadNotInSources(t *testing.T) {
	// The bytes must not appear in this package's source or in the rule:
	// a scan of the meles image or of clamd's database would find them.
	p := Payload()
	if len(p) < 8 {
		t.Fatalf("payload too short: %d bytes", len(p))
	}
	src, err := os.ReadFile("rulescanary.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(src, p) {
		t.Error("rulescanary.go contains the payload")
	}
	if bytes.Contains(Rule("0123456789ab"), p) {
		t.Error("the rule contains the payload")
	}
}

func TestParseReply(t *testing.T) {
	tests := []struct {
		reply     string
		wantHash  string
		wantFound bool
		wantErr   bool
	}{
		{reply: "stream: " + Signature("7dafed1fd0e5") + " FOUND\x00", wantHash: "7dafed1fd0e5", wantFound: true},
		{reply: "1: stream: " + Signature("7dafed1fd0e5") + " FOUND", wantHash: "7dafed1fd0e5", wantFound: true},
		{reply: "stream: OK\x00"},
		{reply: "stream: Eicar-Test-Signature FOUND", wantErr: true},
		{reply: "stream: YARA.MELES_Canary_XYZ.UNOFFICIAL FOUND", wantErr: true},
		{reply: "stream: YARA.MELES_Canary_7dafed1fd0e5 FOUND", wantErr: true},
		{reply: "INSTREAM size limit exceeded. ERROR", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.reply, func(t *testing.T) {
			h, found, err := ParseReply(tt.reply)
			if (err != nil) != tt.wantErr || h != tt.wantHash || found != tt.wantFound {
				t.Errorf("ParseReply = %q, %v, %v; want %q, %v, err %v", h, found, err, tt.wantHash, tt.wantFound, tt.wantErr)
			}
		})
	}
}

func TestRule(t *testing.T) {
	r := string(Rule("0123456789ab"))
	for _, want := range []string{"rule MELES_Canary_0123456789ab", "$c = { 6d 65 ", "condition:"} {
		if !strings.Contains(r, want) {
			t.Errorf("rule lacks %q:\n%s", want, r)
		}
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHash(t *testing.T) {
	dir := t.TempDir()
	if h, _, err := Hash(dir); err != nil || h != "" {
		t.Fatalf("empty dir: %q, %v", h, err)
	}
	write(t, filepath.Join(dir, "a.yar"), "rule a {}")
	write(t, filepath.Join(dir, "b.yara"), "rule b {}")
	write(t, filepath.Join(dir, "main.cvd"), "not a rule")
	h1, mt1, err := Hash(dir)
	if err != nil || len(h1) != 12 {
		t.Fatalf("Hash = %q, %v", h1, err)
	}
	// The canary itself, hidden files and other files do not count.
	write(t, filepath.Join(dir, FileName), string(Rule(h1)))
	write(t, filepath.Join(dir, ".a.yar.tmp"), "partial")
	write(t, filepath.Join(dir, "daily.cvd"), "x")
	if h, _, _ := Hash(dir); h != h1 {
		t.Errorf("hash changed by the canary or other files: %q != %q", h, h1)
	}
	// A changed rule changes the hash and moves the time forward.
	later := mt1.Add(time.Hour)
	write(t, filepath.Join(dir, "a.yar"), "rule a2 {}")
	if err := os.Chtimes(filepath.Join(dir, "a.yar"), later, later); err != nil {
		t.Fatal(err)
	}
	h2, mt2, _ := Hash(dir)
	if h2 == h1 {
		t.Error("hash did not change with the rules")
	}
	if !mt2.Equal(later) {
		t.Errorf("modTime = %v, want %v", mt2, later)
	}
	if h, _, err := FileHash(dir); err != nil || h != h1 {
		t.Errorf("FileHash = %q, %v; want %q", h, err, h1)
	}
	write(t, filepath.Join(dir, FileName), "rule other {}")
	if _, _, err := FileHash(dir); err == nil {
		t.Error("FileHash accepted a file without canary rule")
	}
	if h, _, err := FileHash(t.TempDir()); err != nil || h != "" {
		t.Errorf("FileHash without file = %q, %v", h, err)
	}
}

// The hash must stay what the clamd-proxy reported before the canary, or
// an upgrade would rescan every image: names and contents of the sorted
// files, sha256, the first 12 hex digits.
func TestHashStable(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "meles.yar"), "rule a { condition: true }\n")
	h, _, err := Hash(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := "d364179443be"; h != want { // rulesHash in clamdproxy before the canary
		t.Errorf("Hash = %q, want %q", h, want)
	}
}

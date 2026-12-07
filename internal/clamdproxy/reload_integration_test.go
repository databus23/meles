//go:build integration

package clamdproxy

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/movray/meles/internal/rulescanary"
)

// The reload tests need a clamd of their own whose database directory the
// test writes: `make test-reload` starts one in Docker with a tiny database
// (no ClamAV signatures, no EICAR) and sets
//
//	MELES_TEST_CLAMD_RELOAD    tcp://127.0.0.1:<port> of that clamd
//	MELES_TEST_CLAMD_RELOAD_DB its DatabaseDirectory on this machine
//
// They reproduce a reload that freshclam's NotifyClamd missed, e.g. when
// freshclam replaced a database while clamd was still starting: the files
// on disk are newer than what clamd has loaded, and clamd's SelfCheck does
// not notice (it ran after the files had changed, or not yet).
func reloadEnv(t *testing.T) (upstream, dir string) {
	t.Helper()
	upstream, dir = os.Getenv("MELES_TEST_CLAMD_RELOAD"), os.Getenv("MELES_TEST_CLAMD_RELOAD_DB")
	if upstream == "" || dir == "" {
		t.Skip("MELES_TEST_CLAMD_RELOAD and MELES_TEST_CLAMD_RELOAD_DB not set (make test-reload)")
	}
	return upstream, dir
}

const reloadTimeout = 30 * time.Second

// yaraRule returns a rule that matches the string name.
func yaraRule(name string) string {
	return fmt.Sprintf("rule %s { strings: $a = %q condition: $a }\n", strings.ReplaceAll(name, "-", "_"), name)
}

// ndbSig returns a body-based signature that matches the string name.
func ndbSig(name string) string {
	return fmt.Sprintf("Meles.Test.%s:0:*:%s\n", strings.ReplaceAll(name, "-", "_"), hex.EncodeToString([]byte(name)))
}

// writeDB replaces the test's database files: rules goes to test.yar, sigs
// to test.ndb. A seed signature keeps clamd from refusing an empty database.
func writeDB(t *testing.T, dir, rules, sigs string) {
	t.Helper()
	files := map[string]string{"test.yar": rules, "test.ndb": ndbSig("MELES-SEED") + sigs}
	for name, content := range files {
		// Like freshclam: write a temporary file, then rename it.
		tmp := filepath.Join(dir, "."+name+".tmp")
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// writeDaily replaces daily.cud with a daily database of the given version
// that matches the string name. Unsigned (.cud), as the test cannot sign;
// clamd reports its version in VERSION like that of the real daily.cvd.
func writeDaily(t *testing.T, dir string, version int, name string) {
	t.Helper()
	ndb := []byte(ndbSig(name))
	hdr := fmt.Sprintf("ClamAV-VDB:01 Jan 2026 00-00 +0000:%d:1:90:X:X:meles-test:%d", version, 1767225600+version)
	info := fmt.Sprintf("%s\ndaily.ndb:%d:%x\n", hdr, len(ndb), sha256.Sum256(ndb))
	var b bytes.Buffer
	fmt.Fprintf(&b, "%-512s", hdr)
	tw := tar.NewWriter(&b)
	for _, f := range []struct {
		name string
		data []byte
	}{{"daily.info", []byte(info)}, {"daily.ndb", ndb}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		tw.Write(f.data)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, ".daily.cud.tmp")
	if err := os.WriteFile(tmp, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "daily.cud")); err != nil {
		t.Fatal(err)
	}
}

// clamdCommand sends one command straight to clamd, past the proxy, and
// returns the reply.
func clamdCommand(t *testing.T, upstream, cmd string) string {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintf(conn, "z%s\x00", cmd); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	return strings.TrimRight(string(buf[:n]), "\x00\n")
}

// scan scans content through the proxy and returns the signature, "" if
// clean.
func (e *env) scan(t *testing.T, content string) string {
	t.Helper()
	sess, err := e.client(t, "secret-1").Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sig, err := sess.Scan(context.Background(), strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// loadDirect makes clamd load the current files, past any proxy, as a
// working NotifyClamd would, and waits until it scans with them.
func loadDirect(t *testing.T, upstream, probe string) {
	t.Helper()
	if r := clamdCommand(t, upstream, "RELOAD"); r != "RELOADING" {
		t.Fatalf("RELOAD: %q", r)
	}
	u, _ := url.Parse(upstream)
	deadline := time.Now().Add(reloadTimeout)
	for {
		conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "zINSTREAM\x00")
		binary.Write(conn, binary.BigEndian, uint32(len(probe)))
		conn.Write([]byte(probe))
		binary.Write(conn, binary.BigEndian, uint32(0))
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		conn.Close()
		if strings.Contains(string(buf[:n]), "FOUND") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("clamd did not load the baseline (%s not found)", probe)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// filesHash returns the hash of the rule files in dir.
func filesHash(t *testing.T, dir string) string {
	t.Helper()
	h, _, err := rulescanary.Hash(dir)
	if err != nil || h == "" {
		t.Fatalf("rules hash: %q, %v", h, err)
	}
	return h
}

// writeCanary writes the canary for the rule files in dir, as the last
// file freshclam fetches, and removes it when the test ends: the other
// tests share the directory and run without a canary.
func writeCanary(t *testing.T, dir string) string {
	t.Helper()
	h := filesHash(t, dir)
	path := filepath.Join(dir, rulescanary.FileName)
	tmp := filepath.Join(dir, ".canary.tmp")
	if err := os.WriteFile(tmp, rulescanary.Rule(h), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(path) })
	return h
}

// waitScan waits until a scan through the proxy finds content.
func waitScan(t *testing.T, e *env, content string) {
	t.Helper()
	deadline := time.Now().Add(reloadTimeout)
	for e.scan(t, content) == "" {
		if time.Now().After(deadline) {
			t.Fatalf("%s not found after %s: clamd did not load the new database", content, reloadTimeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The tests below recreate the state after such a start: clamd has loaded
// the old database, the new one is on disk, and nothing tells clamd. Then the
// proxy starts and finds clamd up, as after a restart of the clamd container.

// TestReloadMissedSignatures is the case seen in a cluster: freshclam put a
// new daily database on disk while clamd was starting, NotifyClamd found no
// socket, and clamd kept the old version until the next daily release.
func TestReloadMissedSignatures(t *testing.T) {
	upstream, dir := reloadEnv(t)
	writeDB(t, dir, yaraRule("MELES-SIG-A"), "")
	writeDaily(t, dir, 10, "MELES-SIG-D10")
	loadDirect(t, upstream, "MELES-SIG-D10")
	writeDaily(t, dir, 11, "MELES-SIG-D11")

	e := startProxy(t, upstream, func(p *Proxy) { p.RulesDir, p.ReloadOnStart = dir, true })
	waitScan(t, e, "MELES-SIG-D11")
	v, err := e.client(t, "secret-1").Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v.Signatures, "11+") {
		t.Errorf("VERSION %q after the reload, want daily 11", v.Raw)
	}
}

// TestReloadMissedRules: the same for the YARA rules, whose hash VERSION
// takes from the files on disk. Clients store the version as the key of a
// result; a key with the new rules on a scan with the old ones would never
// be rescanned.
func TestReloadMissedRules(t *testing.T) {
	upstream, dir := reloadEnv(t)
	writeDaily(t, dir, 20, "MELES-RULES-D20")
	writeDB(t, dir, yaraRule("MELES-RULES-A"), "")
	loadDirect(t, upstream, "MELES-RULES-A")
	writeDB(t, dir, yaraRule("MELES-RULES-A")+yaraRule("MELES-RULES-B"), "")
	want := filesHash(t, dir)

	e := startProxy(t, upstream, func(p *Proxy) { p.RulesDir, p.ReloadOnStart = dir, true })
	waitScan(t, e, "MELES-RULES-B")
	v, err := e.client(t, "secret-1").Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Signatures, "+rules."+want) {
		t.Errorf("VERSION %q after the reload, want rules %s", v.Raw, want)
	}
}

// TestNoReloadMissesChanges shows the state the tests above start from: without
// ReloadOnStart, clamd keeps the old database (SelfCheck is 3600 s) while
// VERSION already names the new rules.
func TestNoReloadMissesChanges(t *testing.T) {
	upstream, dir := reloadEnv(t)
	writeDaily(t, dir, 30, "MELES-NORELOAD-D30")
	writeDB(t, dir, yaraRule("MELES-NORELOAD-A"), "")
	loadDirect(t, upstream, "MELES-NORELOAD-A")
	writeDB(t, dir, yaraRule("MELES-NORELOAD-A")+yaraRule("MELES-NORELOAD-B"), "")
	want := filesHash(t, dir)

	e := startProxy(t, upstream, func(p *Proxy) { p.RulesDir = dir })
	time.Sleep(2 * time.Second)
	v, err := e.client(t, "secret-1").Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sig := e.scan(t, "MELES-NORELOAD-B"); sig != "" || !strings.Contains(v.Signatures, "+rules."+want) {
		t.Errorf("VERSION %q, MELES-NORELOAD-B: %q; want the new rules in VERSION and the old ones loaded", v.Raw, sig)
	}
}

// TestCanaryDuringReload: with the canary from the mirror, VERSION names
// the rules clamd has loaded. New rules on disk that clamd has not loaded
// yet, as during a reload after an update, keep the old hash until clamd
// scans with the new ones. Also checks that clamd loads the generated rule.
func TestCanaryDuringReload(t *testing.T) {
	old := canaryTTL
	canaryTTL = 0
	t.Cleanup(func() { canaryTTL = old })
	upstream, dir := reloadEnv(t)
	writeDaily(t, dir, 40, "MELES-CANARY-D40")
	writeDB(t, dir, yaraRule("MELES-CANARY-A"), "")
	hashA := writeCanary(t, dir)
	loadDirect(t, upstream, "MELES-CANARY-A")

	e := startProxy(t, upstream, func(p *Proxy) { p.RulesDir = dir })
	version := func() string {
		t.Helper()
		v, err := e.client(t, "secret-1").Version(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return v.Signatures
	}
	if v := version(); v != "40+rules."+hashA {
		t.Fatalf("VERSION %q, want 40+rules.%s", v, hashA)
	}

	// New rules and canary on disk, clamd not told.
	writeDB(t, dir, yaraRule("MELES-CANARY-A")+yaraRule("MELES-CANARY-B"), "")
	hashB := writeCanary(t, dir)
	if v := version(); v != "40+rules."+hashA {
		t.Errorf("before the reload: VERSION %q, want the loaded rules.%s, not the files' %s", v, hashA, hashB)
	}
	loadDirect(t, upstream, "MELES-CANARY-B")
	if v := version(); v != "40+rules."+hashB {
		t.Errorf("after the reload: VERSION %q, want rules.%s", v, hashB)
	}
	// The canary is not a finding for anything but its marker.
	if sig := e.scan(t, "MELES-CANARY-B"); sig != "YARA.MELES_CANARY_B.UNOFFICIAL" {
		t.Errorf("scan MELES-CANARY-B: %q", sig)
	}
}

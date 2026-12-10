// Package testsock provides unix socket paths for tests.
package testsock

import (
	"os"
	"path/filepath"
	"testing"
)

// Path returns a path for a unix socket in a new temporary directory that
// is removed when the test ends. t.TempDir is not used: with the test's name
// in it, the path can exceed the 104 bytes macOS allows for a socket address.
func Path(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "meles-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "test.sock")
}

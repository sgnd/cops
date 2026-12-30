//go:build !windows

package home

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// A link in the key's place could point at a file somebody else knows. This
// one has the size of a key and, where links have a mode, the mode of a key,
// so only its type gives it away.
func TestSecretKeyRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := strings.Repeat("k", len(finding.SecretKey{}))
	if err := os.WriteFile(filepath.Join(dir, target), append(make([]byte, len(target)-1), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o077)
	err := os.Symlink(target, filepath.Join(dir, keyFile))
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SecretKey(dir); err == nil {
		t.Error("followed the link")
	}
}

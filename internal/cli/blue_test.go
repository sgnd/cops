package cli

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/home"
)

// The run that makes the key says where it is, on stderr, and never shows
// it. Stdout stays one JSON object, and the next run says nothing.
func TestBlueCheckSaysOnceThatItMadeTheKey(t *testing.T) {
	for _, agent := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "cops")
		t.Setenv("COPS_HOME", dir)
		root := tree(t, map[string]string{"a.txt": "hello\n"})
		first := run(t, agent, "blue", "check", root, "--only", "secret")
		if strings.Count(first.stderr, home.KeyPath(dir)) != 1 || !strings.Contains(first.stderr, "same id in every run") {
			t.Errorf("agent %v: stderr = %q, want one note that names the key file", agent, first.stderr)
		}
		if agent {
			decode(t, first.stdout)
		}
		key, err := os.ReadFile(home.KeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range []string{string(key), hex.EncodeToString(key)} {
			if strings.Contains(first.stdout+first.stderr, form) {
				t.Errorf("agent %v: the answer holds the key", agent)
			}
		}
		if again := run(t, agent, "blue", "check", root, "--only", "secret"); again.stderr != "" {
			t.Errorf("agent %v: the second run says %q on stderr, want nothing", agent, again.stderr)
		}
	}
}

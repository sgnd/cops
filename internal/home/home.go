// Package home is cops's own folder, where it keeps what must last between
// runs: ~/.cops, or the folder COPS_HOME names.
package home

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sgnd/cops/internal/finding"
)

const keyFile = "secret-id.key"

// Dir is the folder. It is not created here.
func Dir() (string, error) {
	if d := os.Getenv("COPS_HOME"); d != "" {
		if !filepath.IsAbs(d) {
			return "", errors.New("COPS_HOME is not an absolute path")
		}
		return d, nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("the home folder is not known; set COPS_HOME")
	}
	return filepath.Join(h, ".cops"), nil
}

// KeyPath is where SecretKey keeps the key in dir.
func KeyPath(dir string) string { return filepath.Join(dir, keyFile) }

// SecretKey reads the key for the fingerprints of found secrets from dir,
// and makes it on the first call; made says that this call made it, so the
// caller can tell the person. A key file that is damaged, or that other
// users can read, is an error: a new key in its place would quietly change
// every ID.
func SecretKey(dir string) (k finding.SecretKey, made bool, err error) {
	p := KeyPath(dir)
	k, err = readKey(p)
	if !errors.Is(err, fs.ErrNotExist) {
		return k, false, err
	}
	err = makeKey(dir, p)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return finding.SecretKey{}, false, errors.New("the key file cannot be made in the cops folder")
	}
	made = err == nil
	k, err = readKey(p) // the file's own, also when another run made it first
	return k, made, err
}

func readKey(p string) (k finding.SecretKey, err error) {
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(k)) {
		return k, errors.New("the key file in the cops folder is damaged")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return k, errors.New("the key file in the cops folder can be read by other users; run chmod 600 on it")
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) != len(k) {
		return k, errors.New("the key file in the cops folder cannot be read")
	}
	copy(k[:], b)
	if k == (finding.SecretKey{}) {
		return k, errors.New("the key file in the cops folder is damaged")
	}
	return k, nil
}

// makeKey writes a new key beside p and links it into place, so a reader
// never sees half a key and two runs at once end with one key.
func makeKey(dir, p string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, keyFile+".*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	b := make([]byte, len(finding.SecretKey{}))
	_, _ = rand.Read(b) // never returns an error
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), p)
}

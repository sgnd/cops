package finding

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"path"
	"strings"
)

// The recipe of an ID is a stored format: saved findings and waivers name
// findings by it. A change to it is a new version tag, never a silent edit.
const (
	idTag     = "cops/finding/v1\x00"
	secretTag = "cops/secret/v2\x00"
)

// The fixed text of every secret finding. Nothing taken from the match is
// put in a secret finding's text, so the value cannot reach it.
const (
	secretFix = "remove the secret from the file and from git history, then revoke it and issue a new one"
	secretCWE = "CWE-798"
)

func secretTitle(rule string) string { return "secret found by rule " + rule }

// ID is the fingerprint of a finding: the SHA-256 of a version tag and four
// fields, each written as its length (8 bytes, big endian) and its bytes, as
// 64 lowercase hex characters without a prefix. The lengths keep the fields
// apart, so moving text from one field to the next gives another ID.
//
// The fields are the kind, the rule, the place and the content. The caller
// picks place and content so that the same problem gives the same ID in the
// next run:
//
//   - place names where the problem is without a line number: a file path
//     relative to the scan root, a lockfile and a package name, a host, a
//     resource name;
//   - content is what makes it this problem at that place: a normalised
//     code snippet (CodeID), an advisory ID, a setting's name.
//
// ID refuses the secret kind: a secret's ID is made only by NewSecret, which
// never passes the value on.
func ID(kind Kind, rule, place, content string) (string, error) {
	if kind == KindSecret {
		return "", errors.New("the ID of a secret is made by NewSecret only")
	}
	return idOf(kind, rule, place, []byte(content)), nil
}

// CodeID is the ID of a code finding. The place is the file path relative to
// the scan root (see scanPath). The content is the snippet with each line
// trimmed and empty lines dropped. The line number is not in it, so moving
// or re-indenting the code keeps the ID. The same snippet twice in one file
// is one finding; each occurrence is one of its locations.
func CodeID(rule, file, snippet string) (string, error) {
	p, err := scanPath(file)
	if err != nil {
		return "", err
	}
	return idOf(KindCode, rule, p, []byte(normaliseSnippet(snippet))), nil
}

// SecretKey keys the fingerprints of found secrets. Without it a short
// password could be guessed from its finding's ID by hashing candidates. It
// stays on the machine: IDs made with another key do not match.
type SecretKey [32]byte

// NewSecret builds the finding for a found secret: the kind, the rule, the
// file, the line and a fingerprint, with fixed text. The value is read here,
// once, to compute the fingerprint, and goes nowhere else; Finding has no
// field for it, and Validate refuses a secret finding whose text differs
// from the fixed text. Like CodeID, the line is not in the ID: the same
// secret twice in one file is one finding with two locations. The caller
// sets the severity, confidence and engines.
//
// The rule and the file must come from the engine's rule list and the file
// walk, never from the matched text.
//
// An all-zero key is refused: it would be a key everybody has.
func NewSecret(key SecretKey, rule, file string, line int, value []byte) (Finding, error) {
	p, err := scanPath(file)
	if err != nil {
		return Finding{}, err
	}
	if key == (SecretKey{}) {
		return Finding{}, errors.New("the key for secret fingerprints is not set")
	}
	if !nameRe.MatchString(rule) {
		return Finding{}, errors.New("secret rule is not a rule name")
	}
	return Finding{
		ID:        secretID(key, rule, p, value),
		Kind:      KindSecret,
		Rule:      rule,
		CWE:       secretCWE,
		Locations: []Location{{File: p, Line: line}},
		Title:     secretTitle(rule),
		Fix:       secretFix,
		Reachable: ReachableUnknown,
		Status:    StatusNew,
	}, nil
}

// secretID is the one function that reads a secret's value. It takes
// the HMAC-SHA256 of its own tag and the value, and passes only that on as the content, so
// the ID is the same recipe as every other kind and the value is not kept,
// logged or returned.
func secretID(key SecretKey, rule, file string, value []byte) string {
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte(secretTag))
	h.Write(value)
	return idOf(KindSecret, rule, file, h.Sum(nil))
}

func idOf(kind Kind, rule, place string, content []byte) string {
	h := sha256.New()
	h.Write([]byte(idTag))
	field(h, []byte(kind))
	field(h, []byte(rule))
	field(h, []byte(place))
	field(h, content)
	return hex.EncodeToString(h.Sum(nil))
}

func field(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

// scanPath is a file path as it goes into an ID: relative to the scan root,
// with every backslash made a forward slash on every system, and cleaned.
// An absolute path, a drive path, a network path, a path that leaves the
// root, and the root itself are refused, so one file has one ID wherever
// the scan runs. A caller that gets the error fails; it does not skip the
// finding.
func scanPath(p string) (string, error) {
	s := strings.ReplaceAll(p, `\`, "/")
	if s == "" || strings.HasPrefix(s, "/") || isDrivePath(s) {
		return "", errors.New("path is not relative to the scan root")
	}
	s = path.Clean(s)
	if s == "." || s == ".." || strings.HasPrefix(s, "../") {
		return "", errors.New("path is not inside the scan root")
	}
	return s, nil
}

// isDrivePath says whether s (with forward slashes) starts with a drive
// letter, a colon and a slash, as C:/. A colon anywhere else is part of a
// legal file name.
func isDrivePath(s string) bool {
	if len(s) < 3 || s[1] != ':' || s[2] != '/' {
		return false
	}
	c := s[0] | 0x20 // lower case for letters
	return c >= 'a' && c <= 'z'
}

func normaliseSnippet(s string) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

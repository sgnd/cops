package finding

import "errors"

// Kind is what sort of problem a finding is. The list is closed;
// `check --only` and `--skip` take these words.
type Kind string

// The kinds, in their fixed order.
const (
	KindSecret     Kind = "secret"     // keys, tokens, passwords in files and git history
	KindCode       Kind = "code"       // insecure code patterns (SAST)
	KindDependency Kind = "dependency" // known vulnerable packages (SCA)
	KindPackage    Kind = "package"    // malicious or typosquatted packages
	KindLicense    Kind = "license"    // licences outside the allow list
	KindIaC        Kind = "iac"        // misconfiguration in infrastructure code
	KindImage      Kind = "image"      // image-level problems: base image, user, layers
	KindWorkflow   Kind = "workflow"   // unsafe CI files
	KindPosture    Kind = "posture"    // settings of a repository, cloud account or cluster
	KindWeb        Kind = "web"        // web app and API weaknesses (DAST)
	KindTLS        Kind = "tls"        // TLS configuration of a host
	KindService    Kind = "service"    // services of a host that others can reach
	KindCrypto     Kind = "crypto"     // quantum-vulnerable or weak cryptography
	KindDomain     Kind = "domain"     // the external attack surface of a domain: discovered hosts and subdomains
)

// kinds is the one source of the closed list. Every other package reads it
// through Kinds or ParseKind.
var kinds = []Kind{
	KindSecret, KindCode, KindDependency, KindPackage, KindLicense, KindIaC,
	KindImage, KindWorkflow, KindPosture, KindWeb, KindTLS, KindService, KindCrypto, KindDomain,
}

// Kinds returns the closed list of kinds, in their fixed order.
// The slice is a copy.
func Kinds() []Kind { return append([]Kind(nil), kinds...) }

// ParseKind returns the kind named by s, or an error for a word outside the
// list.
func ParseKind(s string) (Kind, error) {
	for _, k := range kinds {
		if string(k) == s {
			return k, nil
		}
	}
	return "", errors.New("kind is not in the list")
}

// MarshalText refuses a kind outside the list, so none is ever written.
func (k Kind) MarshalText() ([]byte, error) {
	if _, err := ParseKind(string(k)); err != nil {
		return nil, err
	}
	return []byte(k), nil
}

// UnmarshalText takes only a kind from the list.
func (k *Kind) UnmarshalText(b []byte) error {
	v, err := ParseKind(string(b))
	if err != nil {
		return err
	}
	*k = v
	return nil
}

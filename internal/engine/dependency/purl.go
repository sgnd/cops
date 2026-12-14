package dependency

import "strings"

// purlOf is the package URL of a package, by the package URL
// specification: pkg:golang/<module path>@<version> and
// pkg:npm/<name>@<version>, or pkg:npm/%40<scope>/<name>@<version> for a
// scoped name. Each segment is percent-encoded. The name and version have
// passed the checks of the lockfile readers. A Go module path keeps its
// case, as Go module paths are case-sensitive; an npm name is lowercased,
// as the specification asks.
func purlOf(ecosystem, name, ver string) string {
	var segs []string
	typ := "golang"
	if ecosystem == ecosystemNPM {
		typ = "npm"
		name = strings.ToLower(name)
	}
	for _, s := range strings.Split(name, "/") {
		segs = append(segs, escapePURL(s))
	}
	return "pkg:" + typ + "/" + strings.Join(segs, "/") + "@" + escapePURL(ver)
}

// escapePURL percent-encodes every byte but ASCII letters, digits and
// ".-_~".
func escapePURL(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-_~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

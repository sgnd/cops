package dependency

import "strings"

// purlOf is the package URL of a package, by the package URL
// specification: pkg:golang/<module path>@<version> and
// pkg:npm/<name>@<version>, or pkg:npm/%40<scope>/<name>@<version> for a
// scoped name; pkg:maven/<group>/<artifact>@<version>,
// pkg:pypi/<name>@<version>, pkg:composer/<vendor>/<name>@<version> and
// pkg:cargo/<name>@<version>. Each segment is percent-encoded. The name and
// version have passed the checks of the lockfile readers. A Go module path, a
// Maven group and artifact and a crate name keep their case, as they are
// case-sensitive; an npm, PyPI and Packagist name is lowercased, as the
// specification asks.
func purlOf(ecosystem, name, ver string) string {
	var segs []string
	sep := "/"
	typ := "golang"
	switch ecosystem {
	case ecosystemNPM:
		typ = "npm"
		name = strings.ToLower(name)
	case ecosystemMaven:
		typ, sep = "maven", ":" // the name is group:artifact
	case ecosystemPyPI:
		typ = "pypi"
		name = strings.ToLower(name)
	case ecosystemPackagist:
		typ = "composer"
		name = strings.ToLower(name)
	case ecosystemCratesIO:
		typ = "cargo"
	}
	for _, s := range strings.Split(name, sep) {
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

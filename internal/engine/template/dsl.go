package template

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/sgnd/cops/internal/engine/weburl"
)

// vars are the values a template refers to with {{...}}. They are set once
// per run from the target, never from the template, so a template cannot
// point the engine at another host.
type vars map[string]string

// baseVars builds the variables for one target: the scheme, host, port and
// the URLs built from them. Every http path a template gives is read relative
// to these, and the engine always dials the resolved address, so {{Hostname}}
// and the rest only shape the request line, never where the packet goes. An
// IPv6 address has brackets where a port may follow it, and none in {{Host}}.
func baseVars(scheme, host string, port int) vars {
	hostport := weburl.Host(host)
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		hostport = fmt.Sprintf("%s:%d", hostport, port)
	}
	root := scheme + "://" + hostport
	return vars{
		"BaseURL":  root,
		"RootURL":  root,
		"Hostname": hostport,
		"Host":     host,
		"Port":     fmt.Sprint(port),
		"Scheme":   scheme,
	}
}

// tokenRe is one {{...}} reference. The engine resolves the references it
// knows and, when any reference is left, reports that the request cannot be
// built faithfully, so it is skipped rather than sent in a half-built form.
var tokenRe = regexp.MustCompile(`\{\{([^{}]*)\}\}`)

// interpolate replaces the {{...}} references in s with the variables and the
// supported helper functions. ok is false when a reference remains that the
// engine cannot resolve: the caller then skips the request. This fails
// closed: an unresolved reference never sends a malformed or wider request.
func interpolate(s string, v vars) (string, bool) {
	ok := true
	out := tokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		inner := strings.TrimSpace(tok[2 : len(tok)-2])
		if val, found := resolveRef(inner, v); found {
			return val
		}
		ok = false
		return tok
	})
	return out, ok
}

// resolve evaluates one reference: a plain variable, or one of the supported
// pure helper functions applied to a variable or a quoted string. Nesting is
// not evaluated; an unknown name or function is unresolved.
func resolveRef(expr string, v vars) (string, bool) {
	if val, ok := v[expr]; ok {
		return val, true
	}
	name, arg, isCall := parseCall(expr)
	if !isCall {
		return "", false
	}
	a, ok := argValue(arg, v)
	if !ok {
		return "", false
	}
	switch name {
	case "tolower":
		return strings.ToLower(a), true
	case "toupper":
		return strings.ToUpper(a), true
	case "trim":
		return strings.TrimSpace(a), true
	case "len":
		return fmt.Sprint(len(a)), true
	case "md5":
		s := md5.Sum([]byte(a))
		return hex.EncodeToString(s[:]), true
	case "sha1":
		s := sha1.Sum([]byte(a))
		return hex.EncodeToString(s[:]), true
	case "sha256":
		s := sha256.Sum256([]byte(a))
		return hex.EncodeToString(s[:]), true
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(a)), true
	case "base64_decode":
		b, err := base64.StdEncoding.DecodeString(a)
		if err != nil {
			return "", false
		}
		return string(b), true
	case "hex_encode":
		return hex.EncodeToString([]byte(a)), true
	case "url_encode":
		return url.QueryEscape(a), true
	}
	return "", false
}

// parseCall splits "fn(arg)" into the name and the single argument. isCall is
// false for anything that is not one function call with one argument.
func parseCall(expr string) (name, arg string, isCall bool) {
	open := strings.IndexByte(expr, '(')
	if open <= 0 || !strings.HasSuffix(expr, ")") {
		return "", "", false
	}
	name = strings.TrimSpace(expr[:open])
	arg = strings.TrimSpace(expr[open+1 : len(expr)-1])
	if strings.ContainsAny(name, " \t") {
		return "", "", false
	}
	return name, arg, true
}

// argValue reads a helper's argument: a quoted string literal, or a variable
// name. An argument that is itself a call is not evaluated.
func argValue(arg string, v vars) (string, bool) {
	if len(arg) >= 2 && (arg[0] == '"' || arg[0] == '\'') && arg[len(arg)-1] == arg[0] {
		return arg[1 : len(arg)-1], true
	}
	if val, ok := v[arg]; ok {
		return val, true
	}
	return "", false
}

// jsonPath reads a value from JSON by a simple dotted path (".a.b.c"), with
// numeric segments indexing an array. It is a small, safe reader for the
// common extractor case; a full jq expression is not evaluated.
func jsonPath(body []byte, path string) []string {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	cur := doc
	for _, seg := range strings.Split(strings.Trim(path, "."), ".") {
		if seg == "" {
			continue
		}
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil
			}
			cur = next
		case []any:
			i := 0
			if _, err := fmt.Sscanf(seg, "%d", &i); err != nil || i < 0 || i >= len(node) {
				return nil
			}
			cur = node[i]
		default:
			return nil
		}
	}
	return []string{scalar(cur)}
}

func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

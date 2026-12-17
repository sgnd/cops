// Package out renders every command result as one stable JSON envelope.
// The field names, the contract number and the exit codes follow komando's,
// so an agent that knows one reads the other.
package out

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Exit codes are part of the public contract. Agents may branch on them.
// A number keeps the meaning it has in komando; ExitGateFailed is cops's own.
// 4 and 5 (connection, remote command) are not used by cops.
const (
	ExitOK         = 0
	ExitError      = 1 // generic or internal error
	ExitUsage      = 2 // bad flags or arguments
	ExitNotFound   = 3 // target, project, rule, finding ... not found
	ExitPolicy     = 6 // stopped for safety: needs a person's yes or a person at a terminal
	ExitTimeout    = 7 // command or scan timed out
	ExitConflict   = 8 // precondition failed
	ExitGateFailed = 9 // the command ran and the gate failed (cops only)
)

// Contract is the version of the output contract: the envelope, field
// names, error codes and exit codes. Within one contract fields and codes
// are only added, never renamed or removed; a breaking change raises it.
const Contract = 1

// UsageHint is the hint of a usage error that gives none of its own.
const UsageHint = "run with --help for the command reference"

// Error is a typed error with a stable code, an exit code and a hint that
// says how to recover.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	Exit    int    `json:"-"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// WithHint sets the hint.
func (e *Error) WithHint(h string) *Error { e.Hint = h; return e }

// MarshalJSON writes the error with a hint even when its code gave none:
// error.hint always says what to try next.
func (e Error) MarshalJSON() ([]byte, error) {
	type plain Error
	p := plain(e)
	if p.Hint == "" {
		p.Hint = DefaultHint(e.Exit)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the outer encoder decides, as for any field
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DefaultHint is the next step for an error whose code gives no hint, by
// its exit code.
func DefaultHint(exit int) string {
	switch exit {
	case ExitUsage:
		return UsageHint
	case ExitNotFound:
		return "check the name and run it again"
	case ExitPolicy:
		return "stop and tell the user what you want to do and why; no flag lifts this stop for an agent"
	case ExitTimeout:
		return "give it more time with --timeout, or scan a smaller part"
	case ExitConflict:
		return "the state is not what the command expected: look at it again, then run it again"
	case ExitGateFailed:
		return "read data.gate for the failed rules, fix the findings, then run it again; never loosen the gate"
	}
	return "read the message and run it again"
}

// Errf makes an Error with a formatted message.
func Errf(exit int, code, hint, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...), Hint: hint, Exit: exit}
}

// Usage makes a usage error.
func Usage(format string, a ...any) *Error {
	return Errf(ExitUsage, "USAGE", UsageHint, format, a...)
}

// NeedsPerson makes the stop for a step only a person may start.
func NeedsPerson(format string, a ...any) *Error {
	return Errf(ExitPolicy, "NEEDS_PERSON", "", format, a...)
}

// Envelope is the single JSON object printed on stdout for every command.
type Envelope struct {
	OK      bool   `json:"ok"`
	Command string `json:"command"`
	Data    any    `json:"data,omitempty"`
	Error   *Error `json:"error,omitempty"`
	Meta    Meta   `json:"meta"`
}

// Meta is information about the run, not about its result.
type Meta struct {
	Contract   int    `json:"contract"`
	Version    string `json:"version"`
	DurationMS int64  `json:"duration_ms"`
	// Warnings are things that went wrong beside the result.
	Warnings []string `json:"warnings,omitempty"`
	// Truncated: a list stopped at --limit; more items exist.
	Truncated bool `json:"truncated,omitempty"`
}

// Write prints env as one JSON object and a newline. The contract number is
// always set here, so no caller can forget it.
func Write(w io.Writer, env Envelope, pretty bool) error {
	env.Meta.Contract = Contract
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(env); err != nil {
		return err
	}
	_, err := w.Write(escape(b.Bytes()))
	return err
}

// escape writes every character that does not print as a JSON escape, so
// text from what was scanned cannot steer a terminal that shows the
// envelope. The encoder escapes those of ASCII itself, all but DEL; any
// other is inside a JSON string, where an escape means the same.
func escape(b []byte) []byte {
	o := make([]byte, 0, len(b))
	for _, r := range string(b) {
		switch {
		case r < 0x7f || unicode.IsPrint(r):
			o = utf8.AppendRune(o, r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			o = fmt.Appendf(o, `\u%04x\u%04x`, hi, lo)
		default:
			o = fmt.Appendf(o, `\u%04x`, r)
		}
	}
	return o
}

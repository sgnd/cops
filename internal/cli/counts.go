package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// explained adds the notes on the counts to the answer of a check. It takes
// what runCheck returns and changes neither the verdict nor the exit code.
func explained(r Result, err *out.Error) (Result, *out.Error) {
	d, ok := r.Data.(checkData)
	if err != nil || !ok {
		return r, err
	}
	d.Notes = append(d.Notes, countNotes(d.Kinds)...)
	r.Data, r.Text = d, d.text()
	return r, nil
}

// countNotes says what the counts mean that do not explain themselves:
// allowed, not_found, and the requests of a red check with the ports asked.
func countNotes(kinds []engine.KindReport) []string {
	var notes, https []string
	conns := 0
	for _, k := range kinds {
		if n := k.Counts[engine.CountAllowed]; k.Kind == finding.KindSecret && n > 0 {
			notes = append(notes, fmt.Sprintf("secret: allowed %d counts what looked like a secret and was let through, because it reads as a placeholder, a name, a path or the hash of a file; it is not in the findings", n))
		}
		if k.Counts[engine.CountNotFound] > 0 {
			notes = append(notes, fmt.Sprintf("%s: not_found means the folder has no file of this kind, so there was nothing to check", k.Kind))
		}
		// Templates may add requests of their own to a kind, so the engine's
		// count is read, not the kind's.
		for _, e := range k.Engines {
			n := e.Counts[engine.CountRequests]
			switch {
			case n == 0:
			case e.Name == exposure.Name:
				notes = append(notes, portsNote(n))
			case e.Name == web.Name:
				https, conns = append(https, string(k.Kind)), n
			}
		}
	}
	if len(https) > 0 {
		s := fmt.Sprintf("%s: %s to port 443", strings.Join(https, ", "), connections(conns))
		if len(https) > 1 {
			s += "; one check does both kinds, so each shows that count"
		}
		notes = append(notes, s)
	}
	return notes
}

// portsNote names the ports the service check asked, and says why there can
// be more connections than ports.
func portsNote(n int) string {
	ports := exposure.Ports()
	names := make([]string, len(ports))
	for i, p := range ports {
		names[i] = strconv.Itoa(p)
	}
	s := fmt.Sprintf("service: %s to %d ports: %s", connections(n), len(ports), strings.Join(names, ", "))
	if n > len(ports) {
		s += "; each port is asked at every address of the host (localhost often has two, 127.0.0.1 and ::1), and once more over TLS when it gives no clear answer"
	}
	return s
}

func connections(n int) string {
	if n == 1 {
		return "1 connection"
	}
	return fmt.Sprintf("%d connections", n)
}

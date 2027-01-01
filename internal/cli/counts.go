package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/template"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/engine/webactive"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
	"github.com/sgnd/cops/internal/ratebudget"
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
	notes := probeNotes(kinds)
	var https []string
	conns, refused, noHeaders, noHTTPS, noOld, noWeak, refusal := 0, false, false, false, false, false, false
	for _, k := range kinds {
		if n := k.Counts[engine.CountAllowed]; k.Kind == finding.KindSecret && n > 0 {
			notes = append(notes, fmt.Sprintf("secret: allowed %d counts what looked like a secret to a rule and was let through, because it reads as a placeholder, a name, a path or the hash of a file; that rule does not report it, but another rule still may", n))
		}
		if k.Counts[engine.CountNotFound] > 0 {
			notes = append(notes, fmt.Sprintf("%s: not_found means the folder has no file of this kind, so there was nothing to check", k.Kind))
		}
		// Templates may add requests of their own to a kind, so the engine's
		// count is read, not the kind's.
		for _, e := range k.Engines {
			n, unseen := e.Counts[engine.CountRequests], e.Counts[engine.CountNotSeen] > 0
			switch {
			case n == 0:
			case e.Name == exposure.Name:
				notes = append(notes, portsNote(n, unseen))
			case e.Name == web.Name:
				https, conns, refused = append(https, string(k.Kind)), n, unseen
				noHeaders, noHTTPS = e.Counts[engine.CountUnreadable] > 0, e.Counts[engine.CountNoAnswer] > 0
				noOld, noWeak = e.Counts[engine.CountOldTLS] > 0, e.Counts[engine.CountWeakCipher] > 0
				refusal = e.Counts[engine.CountRefused] > 0
			}
		}
	}
	if len(https) > 0 {
		s := fmt.Sprintf("%s: tried %s to port 443", strings.Join(https, ", "), connections(conns))
		if len(https) > 1 {
			s += "; one check does both kinds, so each count includes this"
		}
		if refused {
			s += refusedNote
		}
		notes = append(notes, s)
	}
	if noHTTPS {
		notes = append(notes, strings.Join(https, ", ")+": "+noHTTPSNote)
	}
	if noHeaders {
		notes = append(notes, "web: not complete: the host took the connection, but its response headers did not come or could not be read, so they were not checked")
	}
	if refusal {
		notes = append(notes, "web: the page that answered is "+refusalText+", so the result is about that page, not about the application")
	}
	if noOld {
		notes = append(notes, "tls: could not be judged: whether the host accepts an obsolete TLS version (1.1 or older), as that offer got no answer")
	}
	if noWeak {
		notes = append(notes, "tls: could not be judged: whether the host accepts a weak TLS cipher, as that offer got no answer")
	}
	return notes
}

// refusalText says what the count refused counts (reply.Refused).
const refusalText = "a refusal or an error (HTTP 401, 403, 429 or 5xx)"

// noHTTPSNote says what no_answer means for the passive web check and for
// discovery.
const noHTTPSNote = "no HTTPS was found on port 443: the host refused the connection, or what answers there is not TLS, so there was nothing to check"

// probeNotes says what the templates and the active checks did not check, once
// for each of them with its kinds: a limit they stopped at, requests with no
// whole answer or a compressed one, answers too long to read, and pages that refused.
func probeNotes(kinds []engine.KindReport) []string {
	var order []engine.EngineReport
	under := map[string][]string{}
	for _, k := range kinds {
		for _, e := range k.Engines {
			if e.Name != template.Name && e.Name != webactive.Name {
				continue
			}
			if under[e.Name] == nil {
				order = append(order, e)
			}
			under[e.Name] = append(under[e.Name], string(k.Kind))
		}
	}
	var notes []string
	for _, e := range order {
		who, level, most := "the templates", ratebudget.Template, template.MaxResponse
		if e.Name == webactive.Name {
			who, level, most = "the active checks", ratebudget.Active, webactive.MaxResponse
		}
		ks := strings.Join(under[e.Name], ", ")
		// Pages belong to the web kind, which comes before the others an
		// engine has, so e is its report.
		switch n := e.Counts[engine.CountRefused]; {
		case e.Stopped == engine.StopRefused:
			notes = append(notes, fmt.Sprintf("web: not complete: every page that answered %s was %s, so the application itself was not checked", who, refusalText))
		case n > 0:
			notes = append(notes, fmt.Sprintf("web: refused %d counts pages that answered %s with %s; the result there is about the page that refused, not about the application", n, who, refusalText))
		}
		if e.Stopped != "" && e.Stopped != engine.StopRefused {
			notes = append(notes, fmt.Sprintf("%s: not complete: %s stopped before the end, at %s; what was found until then is listed, the rest was not checked", ks, who, limitText(e.Stopped, level)))
		}
		packed := e.Counts[engine.CountCompressed]
		if n := e.Counts[engine.CountNotSeen] - packed; n > 0 {
			notes = append(notes, fmt.Sprintf("%s: not complete: %d of %d requests of %s got no whole answer, so what they ask was not checked", ks, n, e.Counts[engine.CountRequests], who))
		}
		if packed > 0 {
			notes = append(notes, fmt.Sprintf("web: not complete: %d of %d requests of %s got a compressed answer, which Cops does not unpack, so what they ask was not checked; make the server honor the header Accept-Encoding: identity, which Cops sends, then run the check again", packed, e.Counts[engine.CountRequests], who))
		}
		if n := e.Counts[engine.CountCut]; n > 0 {
			notes = append(notes, fmt.Sprintf("%s: cut %d counts answers to %s that are longer than the %d KiB Cops reads of one; nothing was found in that part, and the rest was not checked", ks, n, who, most>>10))
		}
	}
	return notes
}

// limitText names a limit, with its number where the budget of level sets it.
func limitText(s engine.Stop, level ratebudget.Level) string {
	if s == engine.StopTimeout {
		return "the time --timeout gives each engine"
	}
	lim, ok := ratebudget.LimitsFor(level)
	if !ok {
		return string(s)
	}
	switch s {
	case engine.StopTarget:
		return fmt.Sprintf("the limit of %d requests to one host", lim.PerTarget)
	case engine.StopRun:
		return fmt.Sprintf("the limit of %d requests in one run", lim.RunTotal)
	case engine.StopDeadline:
		return fmt.Sprintf("the limit of %g minutes for one run", lim.RunWallClock.Minutes())
	case engine.StopCanceled:
		return "the moment the run was canceled"
	}
	return "a request its request budget refused"
}

// refusedNote follows a number of connections when some could not be judged:
// those the permission does not cover may be among them.
const refusedNote = "; a connection to an address outside the permission is counted here, but is not made"

// portsNote names the ports the service check asked, and says why there can
// be more connections than ports. unseen says that some could not be judged.
func portsNote(n int, unseen bool) string {
	ports := exposure.Ports()
	names := make([]string, len(ports))
	for i, p := range ports {
		names[i] = strconv.Itoa(p)
	}
	s := fmt.Sprintf("service: tried %s to %d ports: %s", connections(n), len(ports), strings.Join(names, ", "))
	if n > len(ports) {
		s += fmt.Sprintf("; each port is asked at every address of the host, up to %d (localhost often has two, 127.0.0.1 and ::1), and once more over TLS when it gives no clear answer", exposure.MaxAddresses)
	}
	if unseen {
		s += refusedNote
	}
	return s
}

func connections(n int) string {
	if n == 1 {
		return "1 connection"
	}
	return fmt.Sprintf("%d connections", n)
}

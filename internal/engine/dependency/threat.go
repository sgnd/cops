package dependency

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/openfile"
)

// Both files are small; these are far above their size. A test lowers the
// second.
const maxKEV = 64 << 20

var maxEPSS int64 = 512 << 20 // unpacked

var (
	errKEV  = errors.New("dependency engine: the list of exploited vulnerabilities is missing or damaged")
	errEPSS = errors.New("dependency engine: the list of exploit scores is missing or damaged")
)

// threat is what is known of attacks on what an advisory is about: the CVE
// to show, which is the exploited one if there is, whether one of its CVEs
// is known to be exploited, and the highest score.
func (d *pack) threat(a *advisory) (cve string, kev bool, epss float64) {
	for _, c := range a.cves {
		if cve == "" || d.kev[c] && !kev {
			cve = c
		}
		kev = kev || d.kev[c]
		epss = max(epss, d.epss[c])
	}
	return cve, kev, epss
}

// readKEV reads CISA's list of vulnerabilities known to be exploited, and
// returns those in want and how many the list has.
func readKEV(p string, want map[string]bool) (map[string]bool, int, error) {
	f, _, err := openfile.Regular(p)
	if err != nil {
		return nil, 0, errKEV
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKEV+1))
	var list struct {
		Count int `json:"count"`
		List  []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err != nil || len(b) > maxKEV || json.Unmarshal(b, &list) != nil || len(list.List) == 0 || list.Count != len(list.List) {
		return nil, 0, errKEV
	}
	got := map[string]bool{}
	for _, v := range list.List {
		if !cveRe.MatchString(v.CVE) {
			return nil, 0, errKEV
		}
		if want[v.CVE] {
			got[v.CVE] = true
		}
	}
	return got, len(list.List), nil
}

// readEPSS reads the scores of FIRST's Exploit Prediction Scoring System, a
// gzipped CSV file with the columns cve, epss and percentile after a line
// of comment, and returns those in want and how many the file has.
func readEPSS(ctx context.Context, p string, want map[string]bool) (map[string]float64, int, error) {
	f, _, err := openfile.Regular(p)
	if err != nil {
		return nil, 0, errEPSS
	}
	defer f.Close()
	z, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return nil, 0, errEPSS
	}
	limited := &io.LimitedReader{R: z, N: maxEPSS}
	lines := bufio.NewScanner(limited)
	got := map[string]float64{}
	n, header := 0, false
	for lines.Scan() {
		if n%10000 == 0 && ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		line := lines.Text()
		switch {
		case !header && strings.HasPrefix(line, "#"):
			continue
		case !header:
			if line != "cve,epss,percentile" {
				return nil, 0, errEPSS
			}
			header = true
			continue
		}
		n++
		cve, rest, _ := strings.Cut(line, ",")
		word, _, ok := strings.Cut(rest, ",")
		score, err := strconv.ParseFloat(word, 64)
		if !ok || err != nil || !(score >= 0 && score <= 1) || !cveRe.MatchString(cve) {
			return nil, 0, errEPSS
		}
		if want[cve] {
			got[cve] = score
		}
	}
	if lines.Err() != nil || limited.N == 0 || n == 0 {
		return nil, 0, errEPSS
	}
	return got, n, nil
}

// CheckKEV reads the list at p, as a scan does, and counts it.
func CheckKEV(p string) (Tally, error) {
	_, n, err := readKEV(p, nil)
	return Tally{Kinds: map[string]int{"KEV": n}}, err
}

// CheckEPSS reads the scores at p, as a scan does, and counts them.
func CheckEPSS(ctx context.Context, p string) (Tally, error) {
	_, n, err := readEPSS(ctx, p, nil)
	return Tally{Kinds: map[string]int{"EPSS": n}}, err
}

package dependency

import (
	"errors"
	"math"
	"strings"
)

var errCVSS = errors.New("dependency engine: a CVSS vector is not a CVSS 3 base vector")

// cvss3Weights are the weights of the base metrics, from the CVSS 3.1
// specification. PR has its own weights when the scope changes.
var cvss3Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"PR": {"N": 0.85, "L": 0.62, "H": 0.27},
	"UI": {"N": 0.85, "R": 0.62},
	"S":  {"U": 0, "C": 0},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// cvss3Other are the temporal and environmental metrics, which a vector
// may carry and the base score does not read.
var cvss3Other = map[string]bool{
	"E": true, "RL": true, "RC": true, "CR": true, "IR": true, "AR": true,
	"MAV": true, "MAC": true, "MPR": true, "MUI": true, "MS": true, "MC": true, "MI": true, "MA": true,
}

// cvss3Base computes the base score of a CVSS 3.0 or 3.1 vector, by the
// formula of CVSS 3.1. Every base metric must be there once with a known
// value; another metric must be a known temporal or environmental one,
// also once.
func cvss3Base(vector string) (float64, error) {
	rest, ok := strings.CutPrefix(vector, "CVSS:3.1/")
	if !ok {
		if rest, ok = strings.CutPrefix(vector, "CVSS:3.0/"); !ok {
			return 0, errCVSS
		}
	}
	if len(rest) > 200 {
		return 0, errCVSS
	}
	got := map[string]string{}
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || seen[k] || v == "" {
			return 0, errCVSS
		}
		seen[k] = true
		if w, base := cvss3Weights[k]; base {
			if _, known := w[v]; !known {
				return 0, errCVSS
			}
			got[k] = v
		} else if !cvss3Other[k] {
			return 0, errCVSS
		}
	}
	if len(got) != len(cvss3Weights) {
		return 0, errCVSS
	}
	changed := got["S"] == "C"
	pr := cvss3Weights["PR"][got["PR"]]
	if changed {
		switch got["PR"] {
		case "L":
			pr = 0.68
		case "H":
			pr = 0.5
		}
	}
	iss := 1 - (1-cvss3Weights["C"][got["C"]])*(1-cvss3Weights["I"][got["I"]])*(1-cvss3Weights["A"][got["A"]])
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploit := 8.22 * cvss3Weights["AV"][got["AV"]] * cvss3Weights["AC"][got["AC"]] * pr * cvss3Weights["UI"][got["UI"]]
	if impact <= 0 {
		return 0, nil
	}
	if changed {
		return roundUp(math.Min(1.08*(impact+exploit), 10)), nil
	}
	return roundUp(math.Min(impact+exploit, 10)), nil
}

// roundUp is the Roundup function of CVSS 3.1: the smallest number with
// one decimal that is equal to or above x, without the float error of a
// plain ceiling.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}

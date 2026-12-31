package main

// allowed holds every licence a linked module may carry, with the reason.
// Each one is permissive: its terms let cops ship the code under the
// AGPL-3.0 and under the commercial licence, as long as the notices file
// keeps the copyright lines and the licence text.
//
// Adding an id here is a policy change: say why in the pull request.
var allowed = map[string]string{
	"MIT":          "permissive; compatible with AGPL-3.0 and a commercial licence",
	"Apache-2.0":   "permissive with a patent grant; compatible with AGPL-3.0 and a commercial licence; its NOTICE file is kept",
	"BSD-2-Clause": "permissive; compatible with AGPL-3.0 and a commercial licence",
	"BSD-3-Clause": "permissive; compatible with AGPL-3.0 and a commercial licence",
	"ISC":          "permissive; compatible with AGPL-3.0 and a commercial licence",
}

func allowedLicence(id string) bool {
	_, ok := allowed[id]
	return ok
}

// fixtureFiles are the licence fixtures of linked modules that the check
// passes over: files a module's own tests read, which are not linked into
// cops. A key is one file, "module@version/path", with the path under a
// testdata folder; the value is the reason. A new version of the module needs
// its entry read and written again. No linked module needs one today.
//
// Adding a file here is a policy change: say why in the pull request.
var fixtureFiles = map[string]string{}

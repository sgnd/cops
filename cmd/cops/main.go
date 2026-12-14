// Command cops is the entry point of the cops command line.
//
// This is the bootstrap: the command table, the JSON envelope and the
// engines arrive in later changes.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintf(stdout, "cops %s\n", version)
		return 0
	}
	fmt.Fprintln(stderr, "cops: nothing is built yet; try --version")
	return 2
}

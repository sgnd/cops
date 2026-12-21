// Command cops is the entry point of the cops command line. It hands the
// arguments to the command table in internal/cli.
package main

import (
	"io"
	"os"

	"github.com/sgnd/cops/internal/cli"
)

// version and commit are set by the release build with
// -ldflags "-X main.version=vX.Y.Z -X main.commit=SHA". A plain go build
// leaves version "dev", which cops version names a development build.
var (
	version = "dev"
	commit  = ""
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return cli.Run(args, cli.Env{
		Stdout:  stdout,
		Stderr:  stderr,
		Version: version,
		Commit:  commit,
		Agent:   isAgent(stdout, os.Getenv("COPS_AGENT")),
		Confirm: confirm,
	})
}

// isAgent: COPS_AGENT=1, or stdout is not a terminal, means the caller is a
// program and wants the JSON envelope.
func isAgent(stdout io.Writer, env string) bool {
	if env == "1" {
		return true
	}
	f, ok := stdout.(*os.File)
	if !ok {
		return true
	}
	fi, err := f.Stat()
	return err != nil || fi.Mode()&os.ModeCharDevice == 0
}

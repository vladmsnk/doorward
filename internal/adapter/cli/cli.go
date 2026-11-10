// Package cli is the command line: it reads arguments, calls a use case
// and prints the result.
package cli

import (
	"fmt"
	"io"
)

const (
	exitOK    = 0
	exitUsage = 2
)

const usage = `usage: doorward <command>

commands:
  version   print the build's version
  help      print this text
`

// Run executes one command and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer, version string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "doorward", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "doorward: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

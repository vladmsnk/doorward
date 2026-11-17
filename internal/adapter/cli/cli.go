// Package cli is the command line: it reads arguments, calls what
// cmd/doorward wired in, and prints the result.
package cli

import (
	"fmt"
	"io"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usage = `usage: doorward <command>

commands:
  verify FILE   check a journal file: every hash and every link
  version       print the build's version
  help          print this text
`

// Deps is what the commands need from outside this package.
type Deps struct {
	Version string
	Verify  func(path string) (Verified, error)
}

// Verified describes a journal whose chain is intact.
type Verified struct {
	Records int
	Head    string
}

// Run executes one command and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer, deps Deps) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return verify(args[1:], stdout, stderr, deps)
	case "version":
		fmt.Fprintln(stdout, "doorward", deps.Version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "doorward: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

func verify(args []string, stdout, stderr io.Writer, deps Deps) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, "usage: doorward verify FILE\n")
		return exitUsage
	}
	result, err := deps.Verify(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "doorward: %s: %v\n", args[0], err)
		return exitFailed
	}
	if result.Records == 0 {
		fmt.Fprintln(stdout, "0 records")
		return exitOK
	}
	fmt.Fprintf(stdout, "%d records, chain intact, head %s\n", result.Records, result.Head)
	return exitOK
}

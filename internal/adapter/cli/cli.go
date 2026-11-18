// Package cli is the command line: it reads arguments, calls what
// cmd/doorward wired in, and prints the result.
package cli

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usage = `usage: doorward <command>

commands:
  serve         forward every call to one MCP server and record it first
  verify FILE   check an exported journal: every hash and every link
  version       print the build's version
  help          print this text
`

// Deps is what the commands need from outside this package.
type Deps struct {
	Version string
	Verify  func(path string) (Verified, error)
	// Serve runs until the process is told to stop.
	Serve func(config ServeConfig) error
	// Getenv reads the process environment.
	Getenv func(name string) string
}

type ServeConfig struct {
	Listen   string
	Upstream *url.URL
	Server   string
	// DatabaseURL holds a password: it is never printed.
	DatabaseURL  string
	MaxBodyBytes int64
	// UIListen is where the audit pages are served; empty for nowhere.
	UIListen string
	// UIPassword is never printed either.
	UIPassword string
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
	case "serve":
		return serve(args[1:], stderr, deps)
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

func serve(args []string, stderr io.Writer, deps Deps) int {
	var config ServeConfig
	var upstream string
	flags := flag.NewFlagSet("doorward serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&upstream, "upstream", "", "base `URL` of the MCP server (required)")
	flags.StringVar(&config.Server, "server", "", "the upstream's `name` in records (required)")
	flags.StringVar(&config.DatabaseURL, "database-url", "", "PostgreSQL `URL` of the journal; better set as DOORWARD_DATABASE_URL, since a flag shows in the process list")
	flags.StringVar(&config.Listen, "listen", "127.0.0.1:8080", "`address` to listen on")
	flags.Int64Var(&config.MaxBodyBytes, "max-body-bytes", 4<<20, "largest request body that is read, in `bytes`")
	flags.StringVar(&config.UIListen, "ui-listen", "127.0.0.1:8081", "`address` of the audit pages; empty to serve none. Anything but a loopback address needs DOORWARD_UI_PASSWORD")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	// Not the flag's default: the usage text prints defaults, and the URL
	// holds a password.
	if config.DatabaseURL == "" {
		config.DatabaseURL = deps.Getenv("DOORWARD_DATABASE_URL")
	}
	config.UIPassword = deps.Getenv("DOORWARD_UI_PASSWORD")
	problem := ""
	switch target, err := url.Parse(upstream); {
	case flags.NArg() > 0:
		problem = "unexpected argument " + flags.Arg(0)
	case err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https"):
		problem = "--upstream must be an http or https URL"
	case target.User != nil || target.RawQuery != "" || target.Fragment != "":
		problem = "--upstream must not carry credentials, a query or a fragment"
	case !validServerName(config.Server):
		problem = "--server must be 1 to 64 of a-z, 0-9, '-' and '_'"
	case config.DatabaseURL == "":
		problem = "the journal's database is not set: DOORWARD_DATABASE_URL or --database-url"
	case config.MaxBodyBytes < 1:
		problem = "--max-body-bytes must be positive"
	case config.UIListen != "" && !validAddress(config.UIListen):
		problem = "--ui-listen must be host:port"
	case config.UIListen != "" && config.UIPassword == "" && !loopback(config.UIListen):
		// Who can read the audit learns who called what. Off the local
		// machine it is not served to whoever connects.
		problem = "--ui-listen is not a loopback address: set DOORWARD_UI_PASSWORD"
	default:
		config.Upstream = target
	}
	if problem != "" {
		fmt.Fprintf(stderr, "doorward serve: %s\n", problem)
		return exitUsage
	}
	if err := deps.Serve(config); err != nil {
		fmt.Fprintf(stderr, "doorward serve: %v\n", err)
		return exitFailed
	}
	return exitOK
}

func validServerName(name string) bool {
	return name != "" && len(name) <= 64 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

func validAddress(address string) bool {
	_, port, err := net.SplitHostPort(address)
	return err == nil && port != ""
}

func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

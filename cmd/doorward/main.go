package main

import (
	"os"
	"runtime/debug"

	"github.com/vladmsnk/doorward/internal/adapter/cli"
)

// Set by the release build (see .goreleaser.yaml).
var (
	version = "dev"
	commit  = ""
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, buildVersion()))
}

func buildVersion() string {
	c := commit
	if c == "" {
		c = vcsRevision()
	}
	if c == "" {
		return version
	}
	return version + " (" + c + ")"
}

func vcsRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

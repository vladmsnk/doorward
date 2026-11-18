package main

import (
	"os"
	"runtime/debug"

	"github.com/vladmsnk/doorward/internal/adapter/cli"
	"github.com/vladmsnk/doorward/internal/app/inventory"
	"github.com/vladmsnk/doorward/internal/app/journal"
)

// Set by the release build (see .goreleaser.yaml).
var (
	version = "dev"
	commit  = ""
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cli.Deps{
		Version:   buildVersion(),
		Verify:    verifyJournal,
		Serve:     serve,
		Inventory: inventoryOf,
		Getenv:    os.Getenv,
	}))
}

func inventoryOf(path string) (inventory.Report, error) {
	file, err := os.Open(path) //nolint:gosec // the operator names the journal
	if err != nil {
		return inventory.Report{}, err
	}
	defer func() { _ = file.Close() }()
	return inventory.Build(file)
}

func verifyJournal(path string) (cli.Verified, error) {
	file, err := os.Open(path) //nolint:gosec // the operator names the export
	if err != nil {
		return cli.Verified{}, err
	}
	defer func() { _ = file.Close() }()
	count, head, err := journal.Walk(file, nil)
	if err != nil || head == nil {
		return cli.Verified{}, err
	}
	return cli.Verified{Records: count, Head: string(head.Hash)}, nil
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

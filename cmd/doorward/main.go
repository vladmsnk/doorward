// Command doorward is the gateway and its operator commands.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "serve" {
		fmt.Fprintln(os.Stderr, "usage: doorward serve --config doorward.json | version")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "doorward.json", "configuration file")
	_ = fs.Parse(os.Args[2:])
	cfg, err := loadConfig(*path)
	if err == nil {
		err = serve(ctx, cfg, log, nil)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "doorward:", err)
		os.Exit(1)
	}
}

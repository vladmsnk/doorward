package main

import (
	"flag"
	"time"
)

// options holds the flags of all commands: they share one set, so that a
// flag means the same wherever it is given.
type options struct {
	config, file, kid, keyOut, keyFile string
	server, agent, profile, role       string
	policy                             string
	seq                                int64
	since, expiresIn                   time.Duration
	look, refused                      bool
	ops, objects, people               list
	init                               initFlags
	guardian                           guardianFlags
}

// parseFlags returns the set too, for the arguments after the flags.
func parseFlags(cmd string, args []string) (*options, *flag.FlagSet, error) {
	o := &options{}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.StringVar(&o.config, "config", "doorward.json", "configuration file")
	fs.StringVar(&o.file, "file", "", "exported journal")
	fs.StringVar(&o.kid, "kid", "", "key id")
	fs.StringVar(&o.keyOut, "out", "", "key file to write")
	fs.StringVar(&o.keyFile, "key", "", "signing key file")
	fs.StringVar(&o.server, "server", "", "server name")
	fs.StringVar(&o.agent, "agent", "", "agent name")
	fs.Int64Var(&o.seq, "seq", 0, "record of the refused call")
	fs.StringVar(&o.profile, "profile", "", "service profile")
	fs.DurationVar(&o.since, "since", 7*24*time.Hour, "how far back to look")
	fs.DurationVar(&o.expiresIn, "expires-in", 0, "how long a grant lasts; 0 for no end")
	fs.StringVar(&o.role, "role", "", "role of the profile to grant")
	fs.StringVar(&o.policy, "policy", "", "the access policy in plain words")
	fs.BoolVar(&o.look, "look", false, "let the model call read-only tools; its provider then sees their answers")
	fs.BoolVar(&o.refused, "refused", false, "give the model the calls refused since --since")
	fs.Var(&o.people, "person", "person the agent may act for, \"-\" for the agent on its own (repeatable; default anyone)")
	fs.Var(&o.ops, "op", "operation to grant; may be repeated")
	fs.Var(&o.objects, "object", "object the grant is limited to; may be repeated")
	fs.StringVar(&o.init.from, "from", "", "the agents' MCP client file")
	fs.StringVar(&o.init.issuer, "issuer", "", "identity provider's issuer URL")
	fs.StringVar(&o.init.publicURL, "public-url", "", "URL agents reach doorward at")
	fs.StringVar(&o.init.dir, "dir", ".", "directory to write to")
	fs.StringVar(&o.guardian.gateway, "gateway", "", "gateway base URL")
	fs.StringVar(&o.guardian.tokenEnv, "token-env", "", "variable holding a bearer token")
	fs.StringVar(&o.guardian.tokenFile, "token-file", "", "file holding a bearer token; the guardian reads it before each call")
	fs.DurationVar(&o.guardian.every, "every", 30*time.Second, "time between runs")
	fs.BoolVar(&o.guardian.once, "once", false, "run once and exit")
	fs.DurationVar(&o.guardian.ttl, "ttl", time.Hour, "how long the guardian's patches last")
	return o, fs, fs.Parse(args)
}

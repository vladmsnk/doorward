// Command doorward is the gateway and its operator commands.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var version = "dev"

const usage = `usage: doorward <command> [flags]

  init       --from .mcp.json --issuer URL --public-url URL --kid NAME [--dir .]
                                           write a configuration for the servers agents use now
  serve      --config doorward.json        run the gateway
  check      --config doorward.json [--server S] [--token-env V | --token-file F]
                                           try the database, the identity provider and every
                                           server; with an agent's token, say who it is
  verify     --config doorward.json | --file export.jsonl
  export     --config doorward.json        write the journal, one record per line
  keygen     --kid NAME --out FILE         make an Ed25519 signing key (JWK)
  patch sign    --key FILE [patch.json]    sign a patch; prints the JWS
  patch submit  --config F [patch.jws]     accept a signed patch
  patch withdraw --config F --agent NAME [--server S]
                                           draft one patch that takes all access of an agent away
  withdrawal    --config F [RECORD]        list withdrawals, or report one: who, when,
                                           what stopped and how fast, what went on
  patch propose --config F [patch.json]    store an unsigned patch for review
  patch list    --config F                 list proposals: digest, status, proposer
  patch show    --config F DIGEST          print a proposal's patch, ready to sign
  catalog draft  --config F --server S [--profile profiles/ci.json]
                                           draft the confirmations of a server's tools, from
                                           a reviewed profile or from the server's own hints
  adapt      --config F --server S --policy policy.md --dir OUT [--profile P.json] [--look] [--refused]
                                           have a model draft how a new server is read and the
                                           rules for a policy in plain words; --look lets it call
                                           the server's read-only tools
  baseline draft --config F --server S [--since 168h]
                                           draft a grant of what agents were seen using
  grant draft    --config F --agent A --server S --op O [--op O2] [--object X] [--person P] [--expires-in 720h]
  grant draft    --config F --agent A --server S --profile P.json --role R --object X [--person P] [--expires-in 720h]
                                           draft a grant
  approve draft  --config F --seq N [--expires-in 10m]
  enforce draft  --config F --server S [--since 168h]
                                           draft the switch to enforce mode, and say which
                                           recorded calls it would refuse
  guardian   --gateway URL [--token-env V | --token-file F] [--key guardian.jwk] [--every 30s] [--once]
                                           propose patches from what the gateway records
  version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := dispatch(ctx, os.Args[1:], os.Stdin, os.Stdout, log); err != nil {
		fmt.Fprintln(os.Stderr, "doorward:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("see usage")

func dispatch(ctx context.Context, args []string, in io.Reader, out io.Writer, log *slog.Logger) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	if slices.Contains([]string{"patch", "catalog", "baseline", "grant", "approve", "enforce"}, cmd) && len(rest) > 0 {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	configPath := fs.String("config", "doorward.json", "configuration file")
	file := fs.String("file", "", "exported journal")
	kid := fs.String("kid", "", "key id")
	keyOut := fs.String("out", "", "key file to write")
	keyFile := fs.String("key", "", "signing key file")
	server := fs.String("server", "", "server name")
	agent := fs.String("agent", "", "agent name")
	seq := fs.Int64("seq", 0, "record of the refused call")
	profilePath := fs.String("profile", "", "service profile")
	since := fs.Duration("since", 7*24*time.Hour, "how far back to look")
	expiresIn := fs.Duration("expires-in", 0, "how long a grant lasts; 0 for no end")
	role := fs.String("role", "", "role of the profile to grant")
	policyPath := fs.String("policy", "", "the access policy in plain words")
	look := fs.Bool("look", false, "let the model call read-only tools; its provider then sees their answers")
	refused := fs.Bool("refused", false, "give the model the calls refused since --since")
	var ops, objects, people list
	fs.Var(&people, "person", "person the agent may act for, \"-\" for the agent on its own (repeatable; default anyone)")
	fs.Var(&ops, "op", "operation to grant; may be repeated")
	fs.Var(&objects, "object", "object the grant is limited to; may be repeated")
	inf := initFlags{}
	fs.StringVar(&inf.from, "from", "", "the agents' MCP client file")
	fs.StringVar(&inf.issuer, "issuer", "", "identity provider's issuer URL")
	fs.StringVar(&inf.publicURL, "public-url", "", "URL agents reach doorward at")
	fs.StringVar(&inf.dir, "dir", ".", "directory to write to")
	var gf guardianFlags
	fs.StringVar(&gf.gateway, "gateway", "", "gateway base URL")
	fs.StringVar(&gf.tokenEnv, "token-env", "", "variable holding a bearer token")
	fs.StringVar(&gf.tokenFile, "token-file", "", "file holding a bearer token; the guardian reads it before each call")
	fs.DurationVar(&gf.every, "every", 30*time.Second, "time between runs")
	fs.BoolVar(&gf.once, "once", false, "run once and exit")
	fs.DurationVar(&gf.ttl, "ttl", time.Hour, "how long the guardian's patches last")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	withApp := func(f func(*app) error) error {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		a, err := open(ctx, cfg)
		if err != nil {
			return err
		}
		defer a.db.Close()
		return f(a)
	}
	switch cmd {
	case "version":
		fmt.Fprintln(out, version)
		return nil
	case "init":
		inf.kid = *kid
		return initialize(ctx, inf, out)
	case "serve":
		cfg, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		return serve(ctx, cfg, log, nil)
	case "check":
		cfg, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		token, err := tokenFrom(gf.tokenFile, gf.tokenEnv)
		if err != nil {
			return err
		}
		return check(ctx, cfg, *server, token, out)
	case "verify":
		if *file != "" {
			return verifyFile(*file, out)
		}
		return withApp(func(a *app) error {
			n, err := a.j.Verify(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "ok: %d records\n", n)
			return nil
		})
	case "export":
		return withApp(func(a *app) error { return a.j.Export(ctx, out) })
	case "keygen":
		return keygen(*kid, *keyOut, out)
	case "patch sign":
		return sign(*keyFile, fs.Arg(0), in, out)
	case "patch submit", "patch propose":
		body, err := readArg(fs.Arg(0), in)
		if err != nil {
			return err
		}
		return withApp(func(a *app) error {
			var res any
			var err error
			if cmd == "patch submit" {
				res, err = a.rules.Submit(ctx, string(bytes.TrimSpace(body)))
			} else {
				res, err = a.rules.Propose(ctx, body, "cli")
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(res)
		})
	case "patch list":
		return withApp(func(a *app) error {
			list, err := a.db.Proposals().List(ctx)
			for _, p := range list {
				fmt.Fprintf(out, "%s %s %s %s %s\n", p.Digest, p.Status, p.Proposer, p.Created.UTC().Format(time.RFC3339), strings.Join(p.Problems, ","))
			}
			return err
		})
	case "patch show":
		return withApp(func(a *app) error {
			p, err := a.db.Proposals().Get(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			_, err = out.Write(append(p.Payload, '\n'))
			return err
		})
	case "patch withdraw":
		return withApp(func(a *app) error { return withdrawDraft(ctx, a, *agent, *server, out, os.Stderr) })
	case "withdrawal":
		return withApp(func(a *app) error { return withdrawal(ctx, a, fs.Arg(0), out) })
	case "guardian":
		gf.key = *keyFile
		return runGuardian(ctx, gf, out, log)
	case "catalog draft":
		return withApp(func(a *app) error { return catalogDraft(ctx, a, *server, *profilePath, out, os.Stderr) })
	case "adapt":
		cfg, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		return adaptTo(ctx, cfg, adaptAsked{server: *server, policy: *policyPath, profile: *profilePath, dir: inf.dir, look: *look, refused: *refused, since: *since}, out)
	case "grant draft":
		return withApp(func(a *app) error {
			return grantDraft(a, grantAsked{*agent, *server, *profilePath, *role, ops, objects, people, *expiresIn}, out, os.Stderr)
		})
	case "approve draft":
		return withApp(func(a *app) error { return approveDraft(ctx, a, *seq, *expiresIn, out, os.Stderr) })
	case "enforce draft":
		return withApp(func(a *app) error { return enforceDraft(ctx, a, *server, *since, out, os.Stderr) })
	case "baseline draft":
		return withApp(func(a *app) error { return baselineDraft(ctx, a, *server, *since, out) })
	}
	fmt.Fprint(out, usage)
	return errUsage
}

func baselineDraft(ctx context.Context, a *app, server string, since time.Duration, out io.Writer) error {
	recs, err := a.recent(ctx, since)
	if err != nil {
		return err
	}
	p, leftOut := patch.Baseline(server, recs, a.operationsOf(a.rules.Current(), server), now())
	for _, op := range leftOut {
		fmt.Fprintf(os.Stderr, "left out (critical or unconfirmed): %s\n", op)
	}
	if len(p.Rules) == 0 {
		return fmt.Errorf("no read or write calls to %q recorded in the last %s", server, since)
	}
	return writePatch(out, p)
}

func writePatch(out io.Writer, p patch.Patch) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

func readArg(path string, in io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(io.LimitReader(in, 4<<20))
	}
	return os.ReadFile(path) //nolint:gosec // the operator names the file
}

func verifyFile(path string, out io.Writer) error {
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	c := record.NewChain()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if _, err := c.Next(sc.Bytes()); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	n, _ := c.Last()
	fmt.Fprintf(out, "ok: %d records\n", n)
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	D   string `json:"d"`
}

func keygen(kid, path string, out io.Writer) error {
	if kid == "" || path == "" {
		return errors.New("keygen needs --kid and --out")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	enc := base64.RawURLEncoding.EncodeToString
	k := jwk{Kty: "OKP", Crv: "Ed25519", Kid: kid, X: enc(pub), D: enc(priv.Seed())}
	b, _ := json.MarshalIndent(k, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil { //nolint:gosec // the operator names the file
		return err
	}
	fmt.Fprintf(out, `{"kid": %q, "role": "human", "classes": ["widen", "narrow", "observe", "revoke", "settings"], "public_key": %q}`+"\n", kid, enc(pub))
	return nil
}

func loadKey(path string) (string, ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return "", nil, err
	}
	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil || k.Kty != "OKP" || k.Crv != "Ed25519" {
		return "", nil, errors.New("not an Ed25519 JWK")
	}
	seed, err := base64.RawURLEncoding.DecodeString(k.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", nil, errors.New("not an Ed25519 JWK")
	}
	return k.Kid, ed25519.NewKeyFromSeed(seed), nil
}

func sign(keyPath, patchPath string, in io.Reader, out io.Writer) error {
	kid, priv, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	body, err := readArg(patchPath, in)
	if err != nil {
		return err
	}
	payload, err := canonical.Transform(body)
	if err != nil {
		return err
	}
	if _, err := patch.Parse(payload); err != nil {
		return fmt.Errorf("not a patch: %w", err)
	}
	fmt.Fprintln(out, patch.Sign(payload, kid, priv))
	return nil
}

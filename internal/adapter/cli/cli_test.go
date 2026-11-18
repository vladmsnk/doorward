package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func testDeps() Deps {
	return Deps{
		Version: "1.2.3 (abc)",
		Serve: func(config ServeConfig) error {
			if config.DatabaseURL == "postgres://down" {
				return errors.New("the database does not answer")
			}
			if config.DatabaseURL != "postgres://db" {
				return errors.New("the database URL did not arrive")
			}
			return nil
		},
		Getenv: func(string) string { return "" },
		Verify: func(path string) (Verified, error) {
			switch path {
			case "good.jsonl":
				return Verified{Records: 3, Head: "sha256:aa"}, nil
			case "empty.jsonl":
				return Verified{}, nil
			default:
				return Verified{}, errors.New("line 2: the record's hash does not match its content")
			}
		},
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no command", args: nil, wantCode: 2, wantStderr: "usage: doorward"},
		{name: "unknown command", args: []string{"serve-all"}, wantCode: 2, wantStderr: `unknown command "serve-all"`},
		{name: "verify without a file", args: []string{"verify"}, wantCode: 2, wantStderr: "usage: doorward verify FILE"},
		{name: "verify with two files", args: []string{"verify", "a", "b"}, wantCode: 2, wantStderr: "usage: doorward verify FILE"},
		{name: "verify a changed journal", args: []string{"verify", "bad.jsonl"}, wantCode: 1, wantStderr: "bad.jsonl: line 2: the record's hash does not match"},
		{name: "verify", args: []string{"verify", "good.jsonl"}, wantCode: 0, wantStdout: "3 records, chain intact, head sha256:aa\n"},
		{name: "verify an empty journal", args: []string{"verify", "empty.jsonl"}, wantCode: 0, wantStdout: "0 records\n"},
		{name: "serve without flags", args: []string{"serve"}, wantCode: 2, wantStderr: "--upstream must be an http or https URL"},
		{name: "serve with an unknown flag", args: []string{"serve", "--nope"}, wantCode: 2, wantStderr: "flag provided but not defined"},
		{name: "serve with a relative upstream", args: []string{"serve", "--upstream", "tools.internal/mcp", "--server", "invoices", "--database-url", "postgres://db"}, wantCode: 2, wantStderr: "--upstream must be an http or https URL"},
		{name: "serve with a file upstream", args: []string{"serve", "--upstream", "file:///etc/passwd", "--server", "invoices", "--database-url", "postgres://db"}, wantCode: 2, wantStderr: "--upstream must be an http or https URL"},
		{name: "serve with credentials in the upstream", args: []string{"serve", "--upstream", "https://user:pw@tools.internal", "--server", "invoices", "--database-url", "postgres://db"}, wantCode: 2, wantStderr: "must not carry credentials"},
		{name: "serve without a server name", args: []string{"serve", "--upstream", "https://tools.internal", "--database-url", "postgres://db"}, wantCode: 2, wantStderr: "--server must be"},
		{name: "serve with a server name that is not plain", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "In voices", "--database-url", "postgres://db"}, wantCode: 2, wantStderr: "--server must be"},
		{name: "serve without a database", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices"}, wantCode: 2, wantStderr: "the journal's database is not set"},
		{name: "serve with a zero body limit", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--max-body-bytes", "0"}, wantCode: 2, wantStderr: "--max-body-bytes must be positive"},
		{name: "serve with an extra argument", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "extra"}, wantCode: 2, wantStderr: "unexpected argument extra"},
		{name: "serve with the audit on every address and no password", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", ":8081"}, wantCode: 2, wantStderr: "set DOORWARD_UI_PASSWORD"},
		{name: "serve with the audit on a public address and no password", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", "10.1.2.3:8081"}, wantCode: 2, wantStderr: "set DOORWARD_UI_PASSWORD"},
		{name: "serve with an audit address that is not one", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", "localhost"}, wantCode: 2, wantStderr: "--ui-listen must be host:port"},
		{name: "serve with the audit on localhost", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", "localhost:9000"}, wantCode: 0},
		{name: "serve with the audit on IPv6 loopback", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", "[::1]:9000"}, wantCode: 0},
		{name: "serve without the audit pages", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", ""}, wantCode: 0},
		{name: "serve that cannot start", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://down"}, wantCode: 1, wantStderr: "the database does not answer"},
		{name: "serve", args: []string{"serve", "--upstream", "https://tools.internal/base", "--server", "invoices", "--database-url", "postgres://db"}, wantCode: 0},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "doorward 1.2.3 (abc)\n"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "usage: doorward"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, &stdout, &stderr, testDeps())
			if code != tt.wantCode {
				t.Errorf("exit code %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout %q does not contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), tt.wantStderr)
			}
			if tt.wantStderr == "" && stderr.Len() > 0 {
				t.Errorf("unexpected stderr %q", stderr.String())
			}
			if tt.wantStdout == "" && stdout.Len() > 0 {
				t.Errorf("unexpected stdout %q", stdout.String())
			}
		})
	}
}

func FuzzRun(f *testing.F) {
	f.Add("version", "")
	f.Add("verify", "good.jsonl")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, command, arg string) {
		var stdout, stderr bytes.Buffer
		code := Run([]string{command, arg}, &stdout, &stderr, testDeps())
		if code != exitOK && code != exitFailed && code != exitUsage {
			t.Fatalf("exit code %d for %q %q", code, command, arg)
		}
		if code != exitOK && stderr.Len() == 0 {
			t.Fatalf("a refused command %q %q explained nothing", command, arg)
		}
	})
}

func TestServeTakesTheDatabaseFromTheEnvironment(t *testing.T) {
	deps := testDeps()
	deps.Getenv = func(name string) string {
		if name == "DOORWARD_DATABASE_URL" {
			return "postgres://db"
		}
		return ""
	}
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"serve", "--upstream", "https://tools.internal", "--server", "invoices"}, &stdout, &stderr, deps); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

// A wrong invocation must not print the database URL back: it holds a
// password.
func TestServeUsageDoesNotPrintTheDatabaseURL(t *testing.T) {
	deps := testDeps()
	deps.Getenv = func(string) string { return "postgres://doorward:s3cr3t-pw@db/journal" }
	for _, args := range [][]string{{"serve", "--help"}, {"serve", "--nope"}, {"serve", "--upstream", "ftp://x", "--server", "a"}} {
		var stdout, stderr bytes.Buffer
		Run(args, &stdout, &stderr, deps)
		if strings.Contains(stdout.String()+stderr.String(), "s3cr3t-pw") {
			t.Errorf("%v printed the password: %s", args, stderr.String())
		}
	}
}

func TestServeWithAPasswordMayListenAnywhere(t *testing.T) {
	deps := testDeps()
	deps.Getenv = func(name string) string {
		if name == "DOORWARD_UI_PASSWORD" {
			return "s3cr3t-pw"
		}
		return ""
	}
	var got ServeConfig
	deps.Serve = func(config ServeConfig) error { got = config; return nil }
	var stdout, stderr bytes.Buffer
	code := Run([]string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--database-url", "postgres://db", "--ui-listen", ":8081"}, &stdout, &stderr, deps)
	if code != exitOK || got.UIListen != ":8081" || got.UIPassword != "s3cr3t-pw" {
		t.Fatalf("exit %d, config %+v: %s", code, got.UIListen, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "s3cr3t-pw") {
		t.Error("the password was printed")
	}
}

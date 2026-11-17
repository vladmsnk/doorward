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
			if config.Journal == "locked.jsonl" {
				return errors.New("another process is writing this journal")
			}
			return nil
		},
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
		{name: "serve with a relative upstream", args: []string{"serve", "--upstream", "tools.internal/mcp", "--server", "invoices", "--journal", "j"}, wantCode: 2, wantStderr: "--upstream must be an http or https URL"},
		{name: "serve with a file upstream", args: []string{"serve", "--upstream", "file:///etc/passwd", "--server", "invoices", "--journal", "j"}, wantCode: 2, wantStderr: "--upstream must be an http or https URL"},
		{name: "serve with credentials in the upstream", args: []string{"serve", "--upstream", "https://user:pw@tools.internal", "--server", "invoices", "--journal", "j"}, wantCode: 2, wantStderr: "must not carry credentials"},
		{name: "serve without a server name", args: []string{"serve", "--upstream", "https://tools.internal", "--journal", "j"}, wantCode: 2, wantStderr: "--server must be"},
		{name: "serve with a server name that is not plain", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "In voices", "--journal", "j"}, wantCode: 2, wantStderr: "--server must be"},
		{name: "serve without a journal", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices"}, wantCode: 2, wantStderr: "--journal is required"},
		{name: "serve with a zero body limit", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--journal", "j", "--max-body-bytes", "0"}, wantCode: 2, wantStderr: "--max-body-bytes must be positive"},
		{name: "serve with an extra argument", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--journal", "j", "extra"}, wantCode: 2, wantStderr: "unexpected argument extra"},
		{name: "serve that cannot start", args: []string{"serve", "--upstream", "https://tools.internal", "--server", "invoices", "--journal", "locked.jsonl"}, wantCode: 1, wantStderr: "another process is writing this journal"},
		{name: "serve", args: []string{"serve", "--upstream", "https://tools.internal/base", "--server", "invoices", "--journal", "j"}, wantCode: 0},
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

package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no command", args: nil, wantCode: 2, wantStderr: "usage: doorward"},
		{name: "unknown command", args: []string{"serve"}, wantCode: 2, wantStderr: `unknown command "serve"`},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "doorward 1.2.3 (abc)\n"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "usage: doorward"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, &stdout, &stderr, "1.2.3 (abc)")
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
	f.Add("version")
	f.Add("")
	f.Fuzz(func(t *testing.T, arg string) {
		var stdout, stderr bytes.Buffer
		code := Run([]string{arg}, &stdout, &stderr, "v")
		if code != exitOK && code != exitUsage {
			t.Fatalf("exit code %d for %q", code, arg)
		}
		if code == exitUsage && stderr.Len() == 0 {
			t.Fatalf("a refused command %q explained nothing", arg)
		}
	})
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretFromFile(t *testing.T) {
	file := func(body string) string {
		p := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, x := range []struct{ name, value, path, want, err string }{
		{"variable", "hidden", "", "hidden", ""},
		{"file", "", file("hidden\n"), "hidden", ""},
		{"spaces belong to it", "", file(" hid den \r\n"), " hid den ", ""},
		{"both", "hidden", file("hidden"), "", "both"},
		{"neither", "", "", "", "neither SECRET_X nor SECRET_X_FILE is set"},
		{"no such file", "", "/no/such/file", "", "SECRET_X_FILE"},
		{"empty file", "", file("\n"), "", "is empty"},
	} {
		t.Setenv("SECRET_X", x.value)
		t.Setenv("SECRET_X_FILE", x.path)
		got, err := secretFor("server ci", "SECRET_X")
		if got != x.want || (err == nil) != (x.err == "") || (err != nil && !strings.Contains(err.Error(), x.err)) {
			t.Errorf("%s: %q %v", x.name, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "hidden") {
			t.Errorf("%s: the error holds the secret: %v", x.name, err)
		}
	}
}

// An unreadable password must not leave the pages open.
func TestPagesPasswordFromFile(t *testing.T) {
	t.Setenv("DOORWARD_UI_PASSWORD", "")
	t.Setenv("DOORWARD_UI_PASSWORD_FILE", "/no/such/file")
	if _, err := uiHandler(nil, nil, "127.0.0.1:0"); err == nil {
		t.Fatal("served without the password that was asked for")
	}
}

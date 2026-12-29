package main

import (
	"reflect"
	"testing"
	"time"
)

func TestParseFlagsFillsEveryField(t *testing.T) {
	o, fs, err := parseFlags("x", []string{
		"--config", "c", "--file", "f", "--kid", "k", "--out", "o", "--key", "y", "--server", "s", "--agent", "a",
		"--seq", "7", "--profile", "p", "--since", "1h", "--expires-in", "2h", "--role", "r", "--policy", "l",
		"--look", "--refused", "--person", "u", "--op", "v", "--op", "w", "--object", "b",
		"--from", "m", "--issuer", "i", "--public-url", "q", "--dir", "d",
		"--gateway", "g", "--token-env", "e", "--token-file", "t", "--every", "3s", "--once", "--ttl", "4s", "rest",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := &options{
		config: "c", file: "f", kid: "k", keyOut: "o", keyFile: "y", server: "s", agent: "a", profile: "p", role: "r",
		policy: "l", seq: 7, since: time.Hour, expiresIn: 2 * time.Hour, look: true, refused: true,
		ops: list{"v", "w"}, objects: list{"b"}, people: list{"u"},
		init:     initFlags{from: "m", issuer: "i", publicURL: "q", dir: "d"},
		guardian: guardianFlags{gateway: "g", tokenEnv: "e", tokenFile: "t", every: 3 * time.Second, once: true, ttl: 4 * time.Second},
	}
	if !reflect.DeepEqual(o, want) || fs.Arg(0) != "rest" {
		t.Errorf("%+v %q", o, fs.Args())
	}
}

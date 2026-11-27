package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "doorward.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigRefuses(t *testing.T) {
	cases := map[string]string{
		"misspelt member":   `{"public_url":"http://x","servrs":[]}`,
		"no public url":     `{}`,
		"reserved name":     `{"public_url":"http://x","servers":[{"name":"doorward","upstream":"http://u"}]}`,
		"duplicate server":  `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u"},{"name":"a","upstream":"http://v"}]}`,
		"upstream not http": `{"public_url":"http://x","servers":[{"name":"a","upstream":"file:///etc/passwd"}]}`,
		"bad key":           `{"public_url":"http://x","keys":[{"kid":"k","role":"human","public_key":"short"}]}`,
		"unknown role":      `{"public_url":"http://x","keys":[{"kid":"k","role":"root","public_key":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		"half an identity":  `{"public_url":"http://x","identity":{"issuer":"https://idp"}}`,
		"bad proposal ttl":  `{"public_url":"http://x","proposal_ttl":"soon"}`,
	}
	for name, body := range cases {
		if _, err := loadConfig(writeConfig(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(writeConfig(t, `{"public_url":"https://gw.example","servers":[{"name":"jenkins","upstream":"http://j:8080/mcp"}],
	 "keys":[{"kid":"g","role":"guardian","classes":["observe"],"public_key":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.UIListen != "127.0.0.1:8081" || c.DatabaseURLEnv != "DOORWARD_DATABASE_URL" || c.proposalTTL().Hours() != 1 {
		t.Fatalf("%+v", c)
	}
	if tr := c.trust(); tr[0].MaxTTLS != 3600 {
		t.Fatalf("a guardian key without max_ttl gets one hour: %+v", tr)
	}
	if strings.Join(c.serverNames(), ",") != "doorward,jenkins" {
		t.Fatal(c.serverNames())
	}
}

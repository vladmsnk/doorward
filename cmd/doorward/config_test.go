package main

import (
	"fmt"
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
	cases := map[string]string{ //nolint:gosec // names of settings, no secrets
		"misspelt member":               `{"public_url":"http://x","servrs":[]}`,
		"no public url":                 `{}`,
		"reserved name":                 `{"public_url":"http://x","servers":[{"name":"doorward","upstream":"http://u"}]}`,
		"duplicate server":              `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u"},{"name":"a","upstream":"http://v"}]}`,
		"upstream not http":             `{"public_url":"http://x","servers":[{"name":"a","upstream":"file:///etc/passwd"}]}`,
		"bad key":                       `{"public_url":"http://x","keys":[{"kid":"k","role":"human","public_key":"short"}]}`,
		"unknown role":                  `{"public_url":"http://x","keys":[{"kid":"k","role":"root","public_key":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		"half an identity":              `{"public_url":"http://x","identity":{"issuer":"https://idp"}}`,
		"anyone gets the credential":    `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","credential_env":"E","observe_with_credential":true}]}`,
		"no credential to observe with": `{"public_url":"http://x","identity":{"issuer":"https://idp","jwks_url":"https://idp/k"},"servers":[{"name":"a","upstream":"http://u","observe_with_credential":true}]}`,
		"a scope that ends the header":  `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","scopes":["a\", error=\"b"]}]}`,
		"two scopes in one":             `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","scopes":["a b"]}]}`,
		"empty audience":                `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","audience":""}]}`,
		"one audience for two":          `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","audience":"g"},{"name":"b","upstream":"http://v","audience":"g"}]}`,
		"another server's address":      `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u"},{"name":"b","upstream":"http://v","audience":"http://x/mcp/a"}]}`,
		"doorward's own address":        `{"public_url":"http://x","servers":[{"name":"a","upstream":"http://u","audience":"http://x/mcp/doorward"}]}`,
		"bad proposal ttl":              `{"public_url":"http://x","proposal_ttl":"soon"}`,
	}
	const who = `"client_id":"d","client_secret_env":"E"`
	for name, extra := range map[string]string{ //nolint:gosec // names of settings, no secrets
		"unknown agent claim":                 `"agent_claim":"email"`,
		"agent claim in another case":         `"agent_claim":"AZP"`,
		"token checks without an address":     `"introspection":{` + who + `}`,
		"token checks without a client":       `"introspection":{"url":"https://idp/i","client_secret_env":"E"}`,
		"token checks without a secret":       `"introspection":{"url":"https://idp/i","client_id":"d"}`,
		"a secret in the configuration":       `"introspection":{"url":"https://idp/i",` + who + `,"client_secret":"s"}`,
		"events without the metadata":         `"events":{"token_url":"https://idp/t",` + who + `}`,
		"events without the token endpoint":   `"events":{"metadata_url":"https://idp/m",` + who + `}`,
		"events without a client":             `"events":{"metadata_url":"https://idp/m","token_url":"https://idp/t"}`,
		"events at an address that is a file": `"events":{"metadata_url":"file:///etc/passwd","token_url":"https://idp/t",` + who + `}`,
	} {
		cases[name] = `{"public_url":"http://x","identity":{"issuer":"https://idp","jwks_url":"https://idp/k",` + extra + `}}`
	}
	const first = `"url":"https://m/v1/decisions","model":"m"`
	for name, checker := range map[string]string{ //nolint:gosec // addresses, no secrets
		"a chat model for a checker": `"url":"https://m/v1/chat/completions","model":"m"`,
		"a checker's base address":   `"url":"https://m/v1","model":"m"`,
		"a checker without a model":  `"url":"https://m/v1/decisions"`,
		"a checker that passes all":  `"url":"https://m/v1/decisions","model":"m","pass_at":0`,
		"a probability above one":    `"url":"https://m/v1/decisions","model":"m","pass_at":50`,
		"a fallback without a model": first + `,"fallback":{"url":"https://n/v1/decisions","pass_at":0.4}`,
		"a fallback that is a chat":  first + `,"fallback":{"url":"https://n/v1/chat/completions","model":"n","pass_at":0.4}`,
		"a fallback without a bar":   first + `,"fallback":{"url":"https://n/v1/decisions","model":"n"}`,
		"a fallback that passes all": first + `,"fallback":{"url":"https://n/v1/decisions","model":"n","pass_at":0}`,
		"a fallback's key in a file": first + `,"fallback":{"url":"https://n/v1/decisions","model":"n","pass_at":0.4,"key":"k"}`,
	} {
		cases[name] = `{"public_url":"http://x","checker":{` + checker + `}}`
	}
	for name, body := range cases {
		if _, err := loadConfig(writeConfig(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSharedAudienceMustBeAllowed(t *testing.T) {
	const body = `{"public_url":"http://x","identity":{"issuer":"https://idp","jwks_url":"https://idp/k","shared_audience":%t},
	 "servers":[{"name":"a","upstream":"http://u","audience":"g"},{"name":"b","upstream":"http://v","audience":"g"}]}`
	if _, err := loadConfig(writeConfig(t, fmt.Sprintf(body, false))); err == nil {
		t.Fatal("shared without the setting")
	}
	c, err := loadConfig(writeConfig(t, fmt.Sprintf(body, true)))
	if err != nil || c.audience("a") != "g" || c.audience("b") != "g" || c.audience(ToolServer) != "http://x/mcp/doorward" {
		t.Fatal(c, err)
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(writeConfig(t, `{"public_url":"https://gw.example","servers":[{"name":"ci","upstream":"http://j:8080/mcp"}],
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
	if strings.Join(c.serverNames(), ",") != "doorward,ci" {
		t.Fatal(c.serverNames())
	}
	c, err = loadConfig(writeConfig(t, `{"public_url":"http://x","identity":{"issuer":"https://idp","jwks_url":"https://idp/k",
	 "introspection":{"url":"https://idp/i","client_id":"d","client_secret_env":"E"},
	 "events":{"metadata_url":"https://idp/m","token_url":"https://idp/t","client_id":"d","client_secret_env":"E"}}}`))
	if err != nil || c.Identity.Events == nil || c.Identity.Introspection == nil {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestConfigTakesDecisionModels(t *testing.T) {
	for _, checker := range []string{
		`"url":"https://m/api/v1/decisions","model":"m"`,
		`"url":"http://127.0.0.1:8090/v1/systemone","model":"m","pass_at":0.7`,
		`"url":"https://m/api/v1/decisions","model":"m","fallback":{"url":"https://n/v1/decisions","model":"n","pass_at":0.41,"key_env":"K"}`,
	} {
		if _, err := loadConfig(writeConfig(t, `{"public_url":"http://x","checker":{`+checker+`}}`)); err != nil {
			t.Errorf("%s: %v", checker, err)
		}
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
)

// imported is what an MCP client file says about the servers agents use.
type imported struct {
	servers []ServerConfig
	// client is the same file with the servers doorward takes over at
	// doorward's addresses, and without their credentials.
	client []byte
	notes  []string
}

func (im *imported) note(format string, args ...any) {
	im.notes = append(im.notes, fmt.Sprintf(format, args...))
}

var (
	notInName = regexp.MustCompile(`[^a-z0-9]+`)
	// envCredential is a header value whose secret comes from a variable.
	envCredential = regexp.MustCompile(`^([A-Za-z]+ )?\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}$`)
	schemeWord    = regexp.MustCompile(`^[A-Za-z]+ `)
)

// importClients reads the file of an MCP client: "mcpServers", as Claude
// Code and most others have it, or "servers", as VS Code has it.
func importClients(raw []byte, publicURL string) (*imported, error) {
	var file map[string]json.RawMessage
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("not JSON (comments are not allowed): %w", err)
	}
	member := "mcpServers"
	if _, ok := file[member]; !ok {
		member = "servers"
	}
	var entries map[string]map[string]any
	if err := json.Unmarshal(file[member], &entries); err != nil || len(entries) == 0 {
		return nil, errors.New(`no servers under "mcpServers" or "servers"`)
	}
	im, taken := &imported{}, map[string]string{}
	for _, label := range slices.Sorted(maps.Keys(entries)) {
		s, ok := im.server(label, entries[label])
		if !ok {
			continue
		}
		if other, dup := taken[s.Name]; dup {
			return nil, fmt.Errorf("%q and %q would both be called %q: rename one", other, label, s.Name)
		}
		taken[s.Name] = label
		im.servers = append(im.servers, s)
		entries[label]["url"] = httpgw.Resource(publicURL, s.Name)
	}
	if len(im.servers) == 0 {
		return nil, fmt.Errorf("no server doorward can stand in front of: %s", strings.Join(im.notes, "; "))
	}
	file[member], _ = json.Marshal(entries)
	var err error
	im.client, err = json.MarshalIndent(file, "", "  ")
	return im, err
}

// server translates one entry and takes its credentials out. It reports
// false for one that stays as it is, and notes why.
func (im *imported) server(label string, entry map[string]any) (ServerConfig, bool) {
	name := strings.Trim(notInName.ReplaceAllString(strings.ToLower(label), "-"), "-")
	at, _ := entry["url"].(string)
	kind, _ := entry["type"].(string)
	switch u, err := url.Parse(at); {
	case at == "":
		im.note("%s: left as it is, it runs as a local process and doorward stands only before HTTP servers", label)
		return ServerConfig{}, false
	case kind == "sse" || kind == "ws":
		im.note("%s: left as it is, doorward does not speak the transport %q", label, kind)
		return ServerConfig{}, false
	case strings.Contains(at, "${") || err != nil || !isHTTP(at) || u.User != nil:
		im.note("%s: left as it is, its url holds a variable or a password, which doorward.json cannot", label)
		return ServerConfig{}, false
	case !serverName.MatchString(name) || name == ToolServer:
		im.note("%s: left as it is, give it a name of a-z, 0-9 and - other than %q", label, ToolServer)
		return ServerConfig{}, false
	}
	s := ServerConfig{Name: name, Upstream: at}
	headers, _ := entry["headers"].(map[string]any)
	for _, h := range slices.Sorted(maps.Keys(headers)) {
		if strings.EqualFold(h, "Authorization") {
			value, _ := headers[h].(string)
			im.credential(label, &s, value)
			delete(headers, h)
			continue
		}
		im.note("%s: agents go on sending the header %s; doorward can hold only Authorization for them", label, h)
	}
	if len(headers) == 0 {
		delete(entry, "headers")
	}
	for _, own := range []string{"oauth", "headersHelper"} {
		if _, ok := entry[own]; ok {
			delete(entry, own)
			im.note("%s: %s removed, agents now sign in for doorward and not for the server", label, own)
		}
	}
	if s.CredentialEnv == "" {
		s.CredentialEnv, s.CredentialPrefix = variableFor(name), "Bearer "
		im.note("%s: no Authorization header in the file; make a credential for doorward and put it in %s", label, s.CredentialEnv)
	}
	return s, true
}

func variableFor(name string) string {
	return "DOORWARD_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_CREDENTIAL"
}

// credential has doorward take the header's secret from a variable. A
// secret written in the file is not copied anywhere.
func (im *imported) credential(label string, s *ServerConfig, value string) {
	if m := envCredential.FindStringSubmatch(value); m != nil {
		s.CredentialPrefix, s.CredentialEnv = m[1], m[2]
		return
	}
	s.CredentialPrefix, s.CredentialEnv = schemeWord.FindString(value), variableFor(s.Name)
	im.note("%s: its credential is not in a plain variable; put it in %s, without %q, and replace it if the file was shared", label, s.CredentialEnv, s.CredentialPrefix)
}

package message

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func read(body string) Message { return Read("POST", []byte(body), false, Headers{}) }

func TestUnreadable(t *testing.T) {
	cases := map[string]string{
		`{"jsonrpc":"2.0","method":"tools/call"`:                                          "invalid_json",
		"{\"jsonrpc\":\"2.0\",\"method\":\"x\xff\"}":                                      "invalid_utf8",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`: "duplicate_key",
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`:                                      "batch",
		`"ping"`:                   "not_request",
		`{"id":1,"method":"ping"}`: "not_request",
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`:                                                                               "not_request",
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`:                                                                            "not_request",
		`{"jsonrpc":"2.0","id":1,"method":7}`:                                                                                    "not_request",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`:                                                             "not_request",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`:                                                    "not_request",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`:                                                             "not_request",
		`{"jsonrpc":"2.0","id":1}`:                                                                                               "not_request",
		`{"jsonrpc":"2.0","id":1,"Method":"tools/call","method":"ping"}`:                                                         "duplicate_key",
		`{"jsonrpc":"2.0","id":2,"method":"ping","METHOD":"tools/call","params":{"name":"x"}}`:                                   "duplicate_key",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getJobs","Name":"replayBuild"}}`:                        "duplicate_key",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x","arguments":{"jobFullName":"a","JOBFULLNAME":"b"}}}`: "duplicate_key",
		"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"x\"},\"param\u017f\":{\"name\":\"y\"}}":  "duplicate_key",
		`{"jsonrpc":"2.0","id":2,"result":{},"Method":"tools/call"}`:                                                             "not_request",
		`{"jsonrpc":"2.0","id":2,"Method":"tools/call","params":{"name":"x"}}`:                                                   "not_request",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"Name":"x"}}`:                                                   "not_request",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x","Arguments":{}}}`:                                    "not_request",
	}
	for body, want := range cases {
		m := read(body)
		if m.Unreadable != want || m.Readable == (want != "") {
			t.Errorf("%s: got %q readable=%v, want %q", body, m.Unreadable, m.Readable, want)
		}
	}
	if m := Read("POST", []byte("{"), true, Headers{}); m.Unreadable != "too_large" {
		t.Errorf("too large: %q", m.Unreadable)
	}
}

func TestToolCall(t *testing.T) {
	m := read(`{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests","n":2,"p":{"x":[true]}}}}`)
	if !m.Readable || m.Op != "triggerBuild" || m.Protocol || m.Kind != Request || string(m.ID) != `"a-1"` {
		t.Fatalf("%+v", m)
	}
	want := map[string]any{"jobFullName": "string", "n": "number", "p": map[string]any{"x": []any{"boolean"}}}
	if !reflect.DeepEqual(m.ArgsRecord.Shape, want) || len(m.ArgsRecord.SHA256) != 64 || m.Args.Get("jobFullName").Str() != "run-tests" {
		t.Fatalf("%+v", m.ArgsRecord)
	}
	same := read(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{"p":{"x":[true]},"n":2.0,"jobFullName":"run-tests"},"name":"triggerBuild"}}`)
	if same.ArgsRecord.SHA256 != m.ArgsRecord.SHA256 {
		t.Fatal("hash depends on member order or number form")
	}
}

func TestArgsNotExactAreWithheld(t *testing.T) {
	m := read(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":12500.000000000000001}}}`)
	if m.ArgsRecord.SHA256 != "" || m.ArgsRecord.Withheld != "number_not_exact" {
		t.Fatalf("%+v", m.ArgsRecord)
	}
}

func TestProtocolAndOthers(t *testing.T) {
	cases := map[string]struct {
		op       string
		protocol bool
		kind     Kind
	}{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`: {"rpc:initialize", true, Request},
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`:                                        {"rpc:notifications/initialized", true, Notification},
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`:                                                {"rpc:tools/list", true, Request},
		`{"jsonrpc":"2.0","id":3,"method":"tasks/result","params":{"taskId":"x"}}`:                      {"rpc:tasks/result", false, Request},
		`{"jsonrpc":"2.0","id":3,"method":"server/discover"}`:                                           {"rpc:server/discover", true, Request},
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///etc"}}`:             {"rpc:resources/read", false, Request},
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"p"}}`:                         {"rpc:prompts/get", false, Request},
		`{"jsonrpc":"2.0","id":5,"result":{}}`:                                                          {OpResponse, true, Response},
	}
	for body, want := range cases {
		m := read(body)
		if m.Op != want.op || m.Protocol != want.protocol || m.Kind != want.kind || !m.Readable {
			t.Errorf("%s: %+v", body, m)
		}
	}
	if m := read(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`); m.ClientName != "claude-code" {
		t.Errorf("client name %q", m.ClientName)
	}
	for _, hm := range []string{"GET", "DELETE"} {
		if m := Read(hm, nil, false, Headers{}); !m.Protocol || !m.Readable {
			t.Errorf("%s: %+v", hm, m)
		}
	}
}

func TestOnlyPostCarriesAMessage(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deleteJob"}}`)
	for _, hm := range []string{"GET", "DELETE"} {
		if m := Read(hm, body, false, Headers{}); m.Readable || m.Unreadable != "not_request" {
			t.Errorf("%s with a body must not pass as a stream request: %+v", hm, m)
		}
	}
	for _, hm := range []string{"PUT", "PATCH", "OPTIONS", "HEAD"} {
		if m := Read(hm, body, false, Headers{}); m.Readable {
			t.Errorf("%s read as a message", hm)
		}
	}
}

func TestHeaderMismatch(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"getJobs"}}`)
	b64 := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("getJobs")) + "?="
	cases := []struct {
		h    Headers
		want string
	}{
		{Headers{Method: "tools/call", HasMethod: true, Name: "getJobs", HasName: true}, ""},
		{Headers{Name: b64, HasName: true}, ""},
		{Headers{Method: "tools/list", HasMethod: true}, "header_mismatch"},
		{Headers{Name: "deleteJob", HasName: true}, "header_mismatch"},
		{Headers{Name: "=?base64?!!?=", HasName: true}, "header_mismatch"},
		{Headers{Name: "", HasName: true}, "header_mismatch"},
	}
	for _, c := range cases {
		if m := Read("POST", body, false, c.h); m.Unreadable != c.want {
			t.Errorf("%+v: got %q", c.h, m.Unreadable)
		}
	}
}

func TestShapeDepthIsBounded(t *testing.T) {
	deep := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":` + strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20) + `}}`
	m := read(deep)
	s := m.ArgsRecord.Shape
	for i := 0; i < 8; i++ {
		s = s.(map[string]any)["a"]
	}
	if s != "object" {
		t.Fatalf("depth 8 is %v", s)
	}
}

func FuzzRead(f *testing.F) {
	for _, s := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"x":1}}}`, `[]`, `{"jsonrpc":"2.0","id":1,"result":1}`} {
		f.Add([]byte(s), "", "")
	}
	f.Fuzz(func(t *testing.T, body []byte, hm, hn string) {
		m := Read("POST", body, false, Headers{Method: hm, HasMethod: hm != "", Name: hn, HasName: hn != ""})
		if m.Readable == (m.Unreadable != "") {
			t.Fatalf("readable=%v reason=%q", m.Readable, m.Unreadable)
		}
		if m.Readable && m.Op == "" {
			t.Fatal("readable without an operation")
		}
	})
}

func TestShapeIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{`)
	for i := 0; i < 10000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":{"a":[1],"b":"x"}`, i)
	}
	b.WriteString(`}}}`)
	m := read(b.String())
	out, _ := json.Marshal(m.ArgsRecord.Shape)
	if len(out) > 64<<10 || len(m.ArgsRecord.SHA256) != 64 {
		t.Fatalf("shape of %d bytes", len(out))
	}
}

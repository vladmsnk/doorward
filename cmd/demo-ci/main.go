// Command demo-ci answers like a CI server's MCP endpoint, with a few
// tools and invented jobs. Not part of the product. It accepts
// only the bearer token in DEMO_CI_TOKEN, which only doorward has.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

var queued atomic.Int64

var tools = `[
 {"name":"getJobs","description":"Get a paginated list of jobs","inputSchema":{"type":"object","properties":{"parentFullName":{"type":"string"}}},"annotations":{"readOnlyHint":true,"destructiveHint":false}},
 {"name":"getJob","description":"Get a job by its full path","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"}},"required":["jobFullName"]},"annotations":{"readOnlyHint":true,"destructiveHint":false}},
 {"name":"getBuild","description":"Get a specific build or the last build of a job","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"},"buildNumber":{"type":"integer"}},"required":["jobFullName"]},"annotations":{"readOnlyHint":true,"destructiveHint":false}},
 {"name":"triggerBuild","description":"Trigger a build for a job","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"},"parameters":{"type":"object"}},"required":["jobFullName"]}},
 {"name":"cancelBuild","description":"Cancel a running build or a queue entry","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"},"buildNumber":{"type":"integer"}}}},
 {"name":"replayBuild","description":"Replay a Pipeline build with optionally modified script(s)","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"},"mainScript":{"type":"string"}},"required":["jobFullName","mainScript"]}},
 {"name":"createPipeline","description":"Create a new pipeline job with the provided script","inputSchema":{"type":"object","properties":{"jobName":{"type":"string"},"pipelineScript":{"type":"string"}},"required":["jobName","pipelineScript"]},"annotations":{"readOnlyHint":false,"destructiveHint":true}}
]`

var jobs = []string{"run-tests", "deploy-staging", "deploy-prod", longJob}

func main() {
	listen := flag.String("listen", ":9090", "listen address")
	flag.Parse()
	want := os.Getenv("DEMO_CI_TOKEN")
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp-server/mcp", func(w http.ResponseWriter, r *http.Request) {
		if want == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+want)) != 1 {
			http.Error(w, "ci: authentication required", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if m.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch m.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("demo-%d", time.Now().UnixNano()))
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"ci-demo","version":"1"}}}`, m.ID)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":%s}}`, m.ID, tools)
		case "tools/call":
			if m.Params.Name == "triggerBuild" && m.Params.Arguments["jobFullName"] == longJob {
				runLong(w, r, m.ID)
				return
			}
			text := call(m.Params.Name, m.Params.Arguments)
			out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}})
			_, _ = w.Write(out)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, m.ID)
		}
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func call(name string, args map[string]any) string {
	job, _ := args["jobFullName"].(string)
	switch name {
	case "getJobs":
		b, _ := json.Marshal(jobs)
		return string(b)
	case "getJob", "getBuild":
		if job == longJob {
			return long.String()
		}
		return fmt.Sprintf(`{"fullName":%q,"lastBuild":{"number":%d,"result":"SUCCESS"}}`, job, queued.Load())
	case "triggerBuild":
		return fmt.Sprintf(`{"queued":%q,"queueId":%d}`, job, queued.Add(1))
	case "cancelBuild":
		return "STOP_REQUESTED"
	case "replayBuild", "createPipeline":
		return "ran the supplied pipeline script"
	}
	return "unknown tool"
}

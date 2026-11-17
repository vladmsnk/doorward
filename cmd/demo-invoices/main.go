// Command demo-invoices is a small MCP server for trying doorward: three
// tools over invented invoices, plain JSON answers, any bearer token
// accepted. It is not part of the product.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Name            string         `json:"name"`
		Arguments       map[string]any `json:"arguments"`
	} `json:"params"`
}

const tools = `[
 {"name":"list_invoices","description":"List open invoices.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
 {"name":"get_invoice","description":"Get one invoice.","inputSchema":{"type":"object","properties":{"invoice_id":{"type":"string"}},"required":["invoice_id"]},"annotations":{"readOnlyHint":true}},
 {"name":"create_payment_draft","description":"Draft a payment for an invoice. Nothing is paid.","inputSchema":{"type":"object","properties":{"invoice_id":{"type":"string"},"amount":{"type":"number"},"currency":{"type":"string"},"iban":{"type":"string"}},"required":["invoice_id","amount","currency"]}}
]`

var invoices = map[string]string{
	"inv_7Q2M9X4K": `{"invoice_id":"inv_7Q2M9X4K","supplier":"Northwind Paper","amount":1200,"currency":"EUR","status":"open"}`,
	"inv_3F8T1B6R": `{"invoice_id":"inv_3F8T1B6R","supplier":"Lakeside Hosting","amount":349.5,"currency":"EUR","status":"open"}`,
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9090", "address to listen on")
	flag.Parse()
	http.HandleFunc("/mcp", serve)
	server := &http.Server{Addr: *listen, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("demo-invoices: MCP server on http://%s/mcp", *listen)
	log.Fatal(server.ListenAndServe())
}

func serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "this server answers POST only", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		http.Error(w, "a bearer token is required", http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req request
	if json.Unmarshal(body, &req) != nil {
		answer(w, nil, "", `{"code":-32700,"message":"parse error"}`)
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		version := req.Params.ProtocolVersion
		if version == "" {
			version = "2025-06-18"
		}
		answer(w, req.ID, fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"demo-invoices","version":"0.1"}}`, version), "")
	case "ping":
		answer(w, req.ID, `{}`, "")
	case "tools/list":
		answer(w, req.ID, `{"tools":`+tools+`}`, "")
	case "tools/call":
		answer(w, req.ID, call(req.Params.Name, req.Params.Arguments), "")
	default:
		answer(w, req.ID, "", `{"code":-32601,"message":"method not found"}`)
	}
}

func call(tool string, arguments map[string]any) string {
	switch tool {
	case "list_invoices":
		return text(`[` + invoices["inv_7Q2M9X4K"] + `,` + invoices["inv_3F8T1B6R"] + `]`)
	case "get_invoice":
		id, _ := arguments["invoice_id"].(string)
		if invoice, ok := invoices[id]; ok {
			return text(invoice)
		}
		return failure("no such invoice")
	case "create_payment_draft":
		id, _ := arguments["invoice_id"].(string)
		if _, ok := invoices[id]; !ok {
			return failure("no such invoice")
		}
		return text(fmt.Sprintf(`{"draft_id":"draft_%s","status":"draft"}`, strings.TrimPrefix(id, "inv_")))
	default:
		return failure("no such tool")
	}
}

func text(content string) string {
	quoted, _ := json.Marshal(content)
	return `{"content":[{"type":"text","text":` + string(quoted) + `}]}`
}

func failure(message string) string {
	quoted, _ := json.Marshal(message)
	return `{"isError":true,"content":[{"type":"text","text":` + string(quoted) + `}]}`
}

func answer(w http.ResponseWriter, id json.RawMessage, result, rpcError string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	if rpcError != "" {
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":%s}`, id, rpcError)
		return
	}
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
}

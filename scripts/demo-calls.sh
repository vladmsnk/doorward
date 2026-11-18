#!/bin/sh
# Sends a handful of MCP calls to doorward as two different agents would.
# usage: scripts/demo-calls.sh [URL]   (default http://127.0.0.1:8080/mcp)
set -eu

url=${1:-http://127.0.0.1:8080/mcp}

# An unsigned token is enough here: in observe mode doorward reads what a
# token claims and verifies nothing, and the demo server accepts any token.
token() {
	payload=$(printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-')
	printf 'eyJhbGciOiJub25lIn0.%s.demo' "$payload"
}

call() { # call TOKEN USER_AGENT BODY
	curl -sS -o /dev/null -w '%{http_code}  ' "$url" \
		-H "Authorization: Bearer $1" -H "User-Agent: $2" \
		-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
		--data-binary "$3"
	printf '%s\n' "$3" | cut -c1-100
}

assistant=$(token '{"sub":"alice@example.test","act":{"sub":"svc-invoice-assistant"},"azp":"invoice-assistant"}')
coder=$(token '{"sub":"bob@example.test"}')

call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"invoice-assistant","version":"1.4"}}}'
call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_invoices","arguments":{}}}'
call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_invoice","arguments":{"invoice_id":"inv_7Q2M9X4K"}}}'
call "$assistant" 'invoice-assistant/1.4' '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR","iban":"DE02120300000000202051"}}}'
call "$coder" 'claude-code/2.1' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_invoice","arguments":{"invoice_id":"inv_3F8T1B6R"}}}'
call "$coder" 'claude-code/2.1' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_invoice","arguments":{"invoice_id":"inv_3F8T1B6R"}}}'
call "$coder" 'claude-code/2.1' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_3F8T1B6R","amount":349.5,"currency":"EUR"}}}'
call "$coder" 'claude-code/2.1' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_invoice","name":"create_payment_draft"}}'

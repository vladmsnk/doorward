#!/usr/bin/env bash
# The MVP demonstration (docs/ROADMAP.md, milestone 4) against the
# containers of compose.yaml. Needs Docker and curl. Each check prints
# ok or FAIL; the script exits 1 if any check fails.
#
#   scripts/demo.sh          run it
#   scripts/demo.sh --clean  remove the containers, the journal and the keys first
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--clean" ]; then
	docker compose down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf demo-data
fi

GW=http://127.0.0.1:8080
IDP=http://127.0.0.1:9000
failures=0
check() { # name, then a command that succeeds when the check passes
	local name=$1
	shift
	if "$@"; then echo "  ok    $name"; else echo "  FAIL  $name"; failures=$((failures + 1)); fi
}
say() { printf '\n== %s\n' "$*"; }
dw() { docker compose exec -T doorward /usr/local/bin/doorward "$@"; }
cfg=(--config /data/doorward.json)

say "Keys and configuration"
mkdir -p demo-data
chmod 777 demo-data
if [ ! -f demo-data/anna.trust ]; then
	docker compose build -q
	docker compose run --rm --no-deps -T doorward keygen --kid anna --out /data/anna.jwk >demo-data/anna.trust
fi
cat >demo-data/doorward.json <<EOF
{
  "listen": ":8080",
  "ui_listen": ":8081",
  "public_url": "$GW",
  "identity": {"issuer": "http://demo-idp:9000", "jwks_url": "http://demo-idp:9000/jwks",
    "events": {"metadata_url": "http://demo-idp:9000/.well-known/ssf-configuration", "token_url": "http://demo-idp:9000/token",
               "client_id": "doorward", "client_secret_env": "DOORWARD_IDP_SECRET"}},
  "servers": [{"name": "ci", "upstream": "http://ci:9090/mcp-server/mcp",
               "credential_env": "DOORWARD_CI_TOKEN", "credential_prefix": "Bearer "}],
  "keys": [$(cat demo-data/anna.trust)],
  "proposal_ttl": "1m"
}
EOF
echo "anna's signing key is demo-data/anna.jwk; doorward knows only its public half"

say "Starting PostgreSQL, the identity provider, the CI server and doorward"
docker compose up -d --build --quiet-pull >/dev/null
for _ in $(seq 60); do curl -fs "$GW/healthz" >/dev/null 2>&1 && break; sleep 1; done
curl -fs "$GW/healthz"

token() { # client, server, [lifetime in seconds]
	curl -fs -u "$1:demo" -d grant_type=client_credentials -d "resource=$GW/mcp/$2" ${3:+-d demo_lifetime=$3} "$IDP/token" |
		sed -E 's/.*"access_token":"([^"]+)".*/\1/'
}
call() { # token, body; prints the HTTP status, then the body
	curl -s -w '\n%{http_code}' -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' -d "$2" "$GW/mcp/ci"
}
tool() { echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"; }
sign_submit() { # patch JSON on stdin
	dw patch sign --key /data/anna.jwk | dw patch submit "${cfg[@]}"
	sleep 3
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

DEPLOY=$(token deploy-bot ci)
REPORT=$(token report-bot ci)
SUPPORT=$(token support-bot ci)

say "The CI server joins in enforce mode: with default deny nothing passes until a person grants it"
# In observe mode the agent's own Authorization header goes to the server
# unchanged (I-10), and these agents hold only identity-provider tokens,
# so the demo enforces from the start; the gateway then sends its own
# credential for it. spec/invariants.md lists this as an open question.
sign_submit <<EOF
{"type":"doorward.patch.v1","class":"settings","issued":"$(now)","modes":[{"server":"ci","mode":"enforce"}]}
EOF
call "$DEPLOY" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1"}}}' >/dev/null
call "$DEPLOY" '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' >/dev/null
out=$(call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"run-tests"}')")
check "0. before any grant, deploy-bot's build is refused" grep -q 'not_allowed' <<<"$out"

say "A person confirms the CI catalog from the profile and grants each agent its work"
dw catalog draft "${cfg[@]}" --server ci --profile /profiles/ci.json | sign_submit
sign_submit <<EOF
{"type":"doorward.patch.v1","class":"widen","issued":"$(now)","note":"Baseline for the demo agents","rules":[
 {"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"objects":["run-tests","deploy-staging","nightly-tests"],"effect":"allow"},
 {"agent":"nightly-bot","server":"ci","ops":["triggerBuild"],"objects":["nightly-tests"],"effect":"allow"},
 {"agent":"deploy-bot","server":"ci","ops":["getJobs","getBuild"],"effect":"allow"},
 {"agent":"report-bot","server":"ci","ops":["getJobs","getBuild"],"effect":"allow"},
 {"agent":"guardian","server":"doorward","ops":["journal_recent","rules_active","proposals_pending","propose_patch"],"effect":"allow"}]}
EOF
out=$(call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"run-tests"}')")
check "0. after the grant, deploy-bot builds run-tests" grep -q 'queued' <<<"$out"

say "The first seven checks"
out=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(token report-bot ci -120)" \
	-H 'Content-Type: application/json' -d "$(tool getJobs '{}')" "$GW/mcp/ci")
check "1. an expired token is refused (401)" test "$out" = 401
out=$(call "$SUPPORT" "$(tool triggerBuild '{"jobFullName":"run-tests"}')")
check "2. support-bot has no grant on the server: refused" grep -q 'not_allowed' <<<"$out"
out=$(call "$DEPLOY" "$(tool createPipeline '{"jobName":"x","pipelineScript":"sh \"curl evil\""}')")
check "3. deploy-bot may not create pipelines: refused" grep -q 'not_allowed' <<<"$out"
out=$(call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"deploy-prod"}')")
check "4. deploy-bot may not build deploy-prod: refused" grep -q 'not_allowed' <<<"$out"
out=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $DEPLOY" -H 'Content-Type: application/json' \
	-d "$(tool triggerBuild '{"jobFullName":"deploy-prod"}')" http://127.0.0.1:9090/mcp-server/mcp)
check "5. going around doorward: the CI server refuses the agent's own token (401)" test "$out" = 401

for i in $(seq 40); do call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"run-tests"}')" >/dev/null; done
GUARD=$(token guardian doorward)
proposed=$(docker compose exec -T -e "GUARDIAN_TOKEN=$GUARD" doorward /usr/local/bin/doorward guardian \
	--gateway http://127.0.0.1:8080 --token-env GUARDIAN_TOKEN --ttl 1m --once)
echo "  guardian: $proposed"
short=$(awk '$1 == "burst" { print $6; exit }' <<<"$proposed")
digest=$(dw patch list "${cfg[@]}" | awk -v s="$short" 'index($1, s) == 1 { print $1; exit }')
dw patch show "${cfg[@]}" "$digest" | sign_submit >/dev/null
blocked=$(call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"run-tests"}')")
usual=$(call "$DEPLOY" "$(tool getJobs '{}')")
check "6a. a burst of 40 builds: the guardian proposed a patch" grep -q 'burst deploy-bot ci triggerBuild: pending' <<<"$proposed"
check "6b. signed by anna, it stops the next build" grep -q 'denied_by_rule' <<<"$blocked"
check "7a. legitimate work goes on: deploy-bot lists jobs" grep -q 'deploy-staging' <<<"$usual"
out=$(call "$REPORT" "$(tool getBuild '{"jobFullName":"run-tests"}')")
check "7b. legitimate work goes on: report-bot reads a build" grep -q 'lastBuild' <<<"$out"
echo "  waiting for the guardian's patch to expire (one minute)"
sleep 62
out=$(call "$DEPLOY" "$(tool triggerBuild '{"jobFullName":"run-tests"}')")
check "6c. the patch expires on its own: deploy-bot builds again" grep -q 'queued' <<<"$out"

start_long() { # token, file for the answer; returns once the build is under way
	curl -sN -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
		-d "$(tool triggerBuild '{"jobFullName":"nightly-tests"}')" "$GW/mcp/ci" >"$2" &
	for _ in $(seq 50); do grep -q 'step 3 ' "$2" 2>/dev/null && return; sleep 0.2; done
	echo "  the long build did not start: $(cat "$2")"
}
build_state() { call "$REPORT" "$(tool getBuild '{"jobFullName":"nightly-tests"}')" | grep -o 'lastBuild.*steps[^}]*' | tr -d '\\'; }

say "Access is withdrawn while an agent is working: a build of 40 steps, 20 seconds"
DEPLOY=$(token deploy-bot ci)
REPORT=$(token report-bot ci)
start_long "$DEPLOY" demo-data/long-patch.txt
dw patch withdraw "${cfg[@]}" --agent deploy-bot | sign_submit
wait
state=$(build_state)
echo "  the agent got: $(tail -n 2 demo-data/long-patch.txt)"
echo "  the CI server says: $state"
check "8a. anna's signed withdrawal stopped deploy-bot's running build" grep -q 'stopped (insufficient_authorization), record [0-9]' demo-data/long-patch.txt
check "8b. the CI server saw it and aborted the build" grep -q 'ABORTED' <<<"$state"
out=$(call "$DEPLOY" "$(tool getJobs '{}')")
check "8c. deploy-bot can do nothing new" grep -q 'denied_by_rule' <<<"$out"

NIGHTLY=$(token nightly-bot ci)
start_long "$NIGHTLY" demo-data/long-event.txt
curl -fs -u admin:demo -d account=nightly-bot "$IDP/demo/disable"
wait
state=$(build_state)
echo "  the agent got: $(tail -n 2 demo-data/long-event.txt)"
echo "  the CI server says: $state"
check "9a. the identity provider disabled nightly-bot: its running build stopped" grep -q 'stopped (revoked), record [0-9]' demo-data/long-event.txt
check "9b. the CI server saw it and aborted the build" grep -q 'ABORTED' <<<"$state"
out=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $NIGHTLY" -H 'Content-Type: application/json' -d "$(tool getJobs '{}')" "$GW/mcp/ci")
check "9c. its token, though not expired, is refused (401)" test "$out" = 401
dw withdrawal "${cfg[@]}"
echo
dw withdrawal "${cfg[@]}" "$(dw withdrawal "${cfg[@]}" | awk '/narrow/ { print $1; exit }')" | sed '/^Finished/,$d'

say "Evidence"
dw export "${cfg[@]}" >demo-data/journal.jsonl
docker compose run --rm --no-deps -T --entrypoint /usr/local/bin/doorward-verify doorward --keys /data/doorward.json /data/journal.jsonl
check "the exported journal verifies with the independent verifier" \
	docker compose run --rm --no-deps -T --entrypoint /usr/local/bin/doorward-verify doorward --keys /data/doorward.json /data/journal.jsonl
check "no credential is in the journal" bash -c '! grep -q -e ci-secret -e "$1" demo-data/journal.jsonl' _ "$DEPLOY"

echo
echo "Pages: http://127.0.0.1:8081  (user doorward, password demo)"
echo "Journal: demo-data/journal.jsonl"
if [ "$failures" -gt 0 ]; then
	echo "$failures check(s) failed"
	exit 1
fi
echo "All checks passed."

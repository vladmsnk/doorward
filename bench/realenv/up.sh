#!/bin/sh
# Builds and starts everything, loads the company and switches doorward to enforce mode. About two minutes the first time.
#   ./up.sh                       doorward as pinned below
#   DOORWARD_REF=<commit> ./up.sh  another version of doorward
set -e
cd "$(dirname "$0")"
ref=${DOORWARD_REF:-81d0b918}
mkdir -p run
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
rm -f run/kube-* run/*.json run/*.env run/envoy.yaml

if [ "$(cat run/doorward.ref 2>/dev/null)" != "$ref" ]; then
  src=$(mktemp -d)
  git -C "$(git rev-parse --show-toplevel)" archive "$ref" | tar x -C "$src"
  (cd "$src" && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$ref" -o doorward ./cmd/doorward)
  mv "$src/doorward" run/doorward && rm -r "$src"
  echo "$ref" > run/doorward.ref
fi
docker build -q -t realenv/doorward:pinned -f doorward.Dockerfile run >/dev/null
if [ ! -x run/kubernetes-mcp-server ]; then
  dir=$(mktemp -d)
  (cd "$dir" && npm pack --silent kubernetes-mcp-server-linux-amd64@0.2.0 >/dev/null 2>&1 && tar xzf ./*.tgz)
  mv "$dir/package/bin/kubernetes-mcp-server-linux-amd64" run/kubernetes-mcp-server && rm -r "$dir"
fi
docker build -q -t realenv/kubernetes-mcp-server:0.2.0 -f k8s/Dockerfile run >/dev/null

docker compose up -d --quiet-pull postgres kc gitea gitea-mcp pg-mcp pg-mcp-data pg-mcp-support k3s openfga 2>&1 | grep -iE 'error|fail' || true
./k8s/bootstrap.sh & boot=$!
python3 setup.py
wait $boot
docker compose up -d k8s-mcp k8s-mcp-deploy opa envoy doorward 2>&1 | grep -iE 'error|fail' || true
python3 grant.py

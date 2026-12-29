#!/bin/sh
# Loads the company into the cluster and writes one kubeconfig per login to run/.
set -e
cd "$(dirname "$0")/.."
k() { docker compose exec -T k3s kubectl "$@"; }
i=0; until k get nodes 2>/dev/null | grep -qw Ready; do i=$((i+1)); [ $i -gt 90 ] && exit 1; sleep 1; done
for image in rancher/mirrored-pause:3.6 busybox:latest; do   # loaded by hand, so the node needs no registry
  docker image inspect $image >/dev/null 2>&1 || docker pull -q $image >/dev/null
  docker save $image | docker compose exec -T k3s ctr -n k8s.io images import - >/dev/null
done
k apply -f - < k8s/company.yaml >/dev/null
docker compose cp k3s:/var/lib/rancher/k3s/server/tls/server-ca.crt run/k3s-ca.crt >/dev/null 2>&1
ca=$(base64 -w0 run/k3s-ca.crt)
for who in platform deploy-bot; do
  token=$(k create token "$who" -n agents --duration=24h)
  cat > "run/kube-$who" <<EOF
apiVersion: v1
kind: Config
clusters: [{name: k3s, cluster: {server: "https://k3s:6443", certificate-authority-data: $ca}}]
users: [{name: $who, user: {token: "$token"}}]
contexts: [{name: k3s, context: {cluster: k3s, user: $who}}]
current-context: k3s
EOF
  chmod 644 "run/kube-$who"   # read by the MCP server's container user; throwaway tokens of a local cluster
done

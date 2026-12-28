#!/usr/bin/env bash
# Rollback drill on a local kind cluster: install, push a broken upgrade, prove the old version
# still serves, roll back, check health. KEEP=1 keeps the cluster afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=gk-drill
CTX="kind-$CLUSTER"   # every kubectl/helm call names this context, so no other cluster is touched
NS=gatekeeper
RELEASE=gk
SERVICE="$RELEASE-mcp-gatekeeper"
k() { kubectl --context "$CTX" -n "$NS" "$@"; }
h() { helm --kube-context "$CTX" -n "$NS" "$@"; }
step() { echo; echo "== [$((SECONDS))s] $*"; }

forward=""
created=0
forward_log=$(mktemp)
stop_forward() {
  [ -n "$forward" ] || return 0
  kill "$forward" 2>/dev/null || true
  wait "$forward" 2>/dev/null || true
  forward=""
}
cleanup() {
  stop_forward
  rm -f "$forward_log"
  if [ "$created" = 1 ] && [ -z "${KEEP:-}" ]; then
    kind delete cluster --name "$CLUSTER"
  fi
}
trap cleanup EXIT

check() {
  # forward to a pod the Service really routes to (a ready endpoint), then run one MCP session
  local pod
  pod=$(k get endpointslices -l "kubernetes.io/service-name=$SERVICE" \
    -o jsonpath='{range .items[*].endpoints[?(@.conditions.ready==true)]}{.targetRef.name}{"\n"}{end}' | head -1)
  [ -n "$pod" ] || { echo "no ready endpoint"; return 1; }
  echo "    serving pod: $pod ($(k get pod "$pod" -o jsonpath='{.spec.containers[0].image}'))"
  # kubectl itself (not the k function), so $! is the process to stop. A free local port each time.
  : >"$forward_log"
  kubectl --context "$CTX" -n "$NS" port-forward "pod/$pod" :8000 >"$forward_log" 2>&1 &
  forward=$!
  local port=""
  for _ in $(seq 1 30); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$forward_log")
    [ -n "$port" ] && break
    sleep 1
  done
  [ -n "$port" ] || { echo "port-forward did not start:"; cat "$forward_log"; return 1; }
  uv run python scripts/drill_check.py "http://127.0.0.1:$port/mcp"
  stop_forward
}

step "create cluster and load the image"
if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --wait 120s
  created=1
fi
docker build -q -t mcp-gatekeeper:v1 .
kind load docker-image mcp-gatekeeper:v1 --name "$CLUSTER"

step "start a throwaway database"
kubectl --context "$CTX" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CTX" apply -f - >/dev/null
k create configmap pg-init --from-file=01-roles.sql=docker/init/01-roles.sql --from-file=02-schema.sql=benchmarks/schema.sql \
  --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f deploy/kind/postgres.yaml >/dev/null
k rollout status deployment/postgres --timeout=180s
GATEKEEPER_AUTH_TOKEN=$(openssl rand -hex 32)   # fresh every run, never written to disk
export GATEKEEPER_AUTH_TOKEN
for name in gatekeeper-db:postgres gatekeeper-db-broken:no-such-host; do
  k create secret generic "${name%%:*}" \
    --from-literal=DATABASE_URL="postgresql://gatekeeper_app:gatekeeper_app@${name##*:}:5432/gatekeeper" \
    --from-literal=AUTH_TOKEN="$GATEKEEPER_AUTH_TOKEN" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
done

step "install (good release)"
h upgrade --install "$RELEASE" deploy/helm/mcp-gatekeeper --set image.tag=v1 --wait --timeout 180s >/dev/null
good=$(h history "$RELEASE" -o json | uv run python -c 'import json,sys; print(json.load(sys.stdin)[-1]["revision"])')
check

step "upgrade with a broken database URL (must fail)"
if h upgrade "$RELEASE" deploy/helm/mcp-gatekeeper --set image.tag=v1 \
  --set database.existingSecret=gatekeeper-db-broken --wait --timeout 60s >/dev/null 2>&1; then
  echo "FAIL: the broken upgrade reported success"
  exit 1
fi
echo "    upgrade failed as expected"
k get pods -l app.kubernetes.io/name=mcp-gatekeeper

step "the old version still serves during the failed upgrade"
check

step "roll back to revision $good"
h rollback "$RELEASE" "$good" --wait --timeout 180s
k rollout status "deployment/$SERVICE" --timeout=120s
check

step "history"
h history "$RELEASE"
echo
echo "DRILL PASSED in ${SECONDS}s"

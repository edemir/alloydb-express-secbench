#!/usr/bin/env bash
set -euo pipefail

# End-to-end CI runner:
#   1. Provision ephemeral AlloyDB Express (PG 18) cluster
#   2. Hydrate schema + canary data (or optional prod --schema-only dump + canaries)
#   3. Start TenantVault locally against AlloyDB Auth Proxy and run destructive QA suite
#   4. Unconditionally tear down the ephemeral cluster on EXIT

: "${PROJECT_ID:?Set PROJECT_ID (dedicated security sandbox project)}"
: "${REGION:?Set REGION (e.g., us-west1)}"

MODE="${MODE:-patched}"
CLUSTER_ID="${CLUSTER_ID:-secbench-$(date +%Y%m%d%H%M%S)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

export PROJECT_ID REGION CLUSTER_ID

cleanup() {
  echo "==> Running guaranteed cleanup for ${CLUSTER_ID}..."
  if [[ -n "${APP_PID:-}" ]]; then
    kill "${APP_PID}" 2>/dev/null || true
  fi
  if [[ -n "${PROXY_PID:-}" ]]; then
    kill "${PROXY_PID}" 2>/dev/null || true
  fi
  "${SCRIPT_DIR}/teardown_ephemeral.sh" || true
}
trap cleanup EXIT

"${SCRIPT_DIR}/provision_ephemeral.sh"

INSTANCE_URI="projects/${PROJECT_ID}/locations/${REGION}/clusters/${CLUSTER_ID}/instances/primary"
echo "==> Starting AlloyDB Auth Proxy on 127.0.0.1:55432..."
alloydb-auth-proxy --psc --auto-iam-authn --address=127.0.0.1 --port=55432 "${INSTANCE_URI}" &
PROXY_PID=$!
sleep 5

echo "==> Hydrating ephemeral AlloyDB Express in '${MODE}' mode..."
cd "${REPO_ROOT}"
python3 -m scanner.hydrate --mode "${MODE}"

echo "==> Starting TenantVault (VULN_MODE=$([[ "${MODE}" == "vulnerable" ]] && echo true || echo false))..."
VULN_MODE="$([[ "${MODE}" == "vulnerable" ]] && echo true || echo false)" \
  uvicorn tenantvault.app:app --host 127.0.0.1 --port 8080 &
APP_PID=$!
sleep 3

echo "==> Running destructive isolation & catalog audit suite..."
python3 -m scanner.integrity_suite --base-url http://127.0.0.1:8080 --output-dir reports

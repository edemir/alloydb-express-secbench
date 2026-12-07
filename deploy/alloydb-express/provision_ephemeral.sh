#!/usr/bin/env bash
set -euo pipefail

# Provision an ephemeral AlloyDB Express (PostgreSQL 18, 1 vCPU, PSC, IAM auth)
# cluster inside a dedicated security-sandbox GCP project.
#
# Required env vars:
#   PROJECT_ID   — Dedicated security-sandbox GCP project ID (never production!)
#   REGION       — AlloyDB Express region (e.g., us-west1)
#
# Optional env vars:
#   CLUSTER_ID   — Ephemeral cluster name (default: secbench-<timestamp>)
#   VPC_NETWORK  — VPC network name (default: secbench-vpc)
#   VPC_SUBNET   — VPC subnet name (default: secbench-subnet)

: "${PROJECT_ID:?Set PROJECT_ID (dedicated security sandbox project)}"
: "${REGION:?Set REGION (e.g., us-west1)}"

RUN_SUFFIX="${RUN_SUFFIX:-$(date +%Y%m%d%H%M%S)}"
CLUSTER_ID="${CLUSTER_ID:-secbench-${RUN_SUFFIX}}"
VPC_NETWORK="${VPC_NETWORK:-secbench-vpc}"
VPC_SUBNET="${VPC_SUBNET:-secbench-subnet}"
VPC_SUBNET_RANGE="${VPC_SUBNET_RANGE:-10.30.0.0/24}"

ACCESS_TOKEN="${CLOUDSDK_AUTH_ACCESS_TOKEN:-$(gcloud auth print-access-token)}"

echo "==> Ensuring VPC (${VPC_NETWORK}) and subnet (${VPC_SUBNET}) exist in ${PROJECT_ID}..."
if ! gcloud compute networks describe "${VPC_NETWORK}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute networks create "${VPC_NETWORK}" \
    --subnet-mode=custom \
    --project="${PROJECT_ID}"
fi

if ! gcloud compute networks subnets describe "${VPC_SUBNET}" --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute networks subnets create "${VPC_SUBNET}" \
    --network="${VPC_NETWORK}" \
    --region="${REGION}" \
    --range="${VPC_SUBNET_RANGE}" \
    --enable-private-ip-google-access \
    --project="${PROJECT_ID}"
fi

echo "==> Creating ephemeral AlloyDB Express (POSTGRES_18, PSC) cluster: ${CLUSTER_ID}..."
EPHEMERAL_PW="Aa1!$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)#9z"
OP_JSON="$(curl -fsSL -X POST \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "X-Goog-User-Project: ${PROJECT_ID}" \
  -d "{\"databaseVersion\":\"POSTGRES_18\",\"expressConfig\":{\"enabled\":true},\"pscConfig\":{\"pscEnabled\":true},\"initialUser\":{\"password\":\"${EPHEMERAL_PW}\"}}" \
  "https://alloydb.googleapis.com/v1beta/projects/${PROJECT_ID}/locations/${REGION}/clusters?clusterId=${CLUSTER_ID}")"
unset EPHEMERAL_PW

OP_NAME="$(printf '%s' "${OP_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('name',''))")"
echo "Cluster creation LRO: ${OP_NAME}"

for _ in $(seq 1 90); do
  OP_POLL="$(curl -fsSL \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "X-Goog-User-Project: ${PROJECT_ID}" \
    "https://alloydb.googleapis.com/v1beta/${OP_NAME}")"
  OP_STATUS="$(printf '%s' "${OP_POLL}" | python3 -c "
import json, sys
d = json.load(sys.stdin)
if not d.get('done'):
    print('RUNNING')
elif 'error' in d:
    print('ERROR:' + json.dumps(d['error']))
else:
    print('DONE')
")"
  if [[ "${OP_STATUS}" == "DONE" ]]; then
    echo "Cluster ${CLUSTER_ID} is ready."
    break
  elif [[ "${OP_STATUS}" == ERROR:* ]]; then
    echo "ERROR: Cluster creation failed: ${OP_STATUS#ERROR:}" >&2
    exit 1
  fi
  sleep 5
done

echo "==> Creating Zonal 1-CPU PSC primary instance..."
gcloud alloydb instances create primary \
  --cluster="${CLUSTER_ID}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --instance-type=PRIMARY \
  --availability-type=ZONAL \
  --cpu-count=1 \
  --allowed-psc-projects="${PROJECT_ID}" \
  --psc-auto-connections="project=${PROJECT_ID},network=projects/${PROJECT_ID}/global/networks/${VPC_NETWORK}" \
  --enable-psc-auto-connection-policy \
  --enable-psc-auto-dns \
  --database-flags="alloydb.iam_authentication=on"

INSTANCE_URI="projects/${PROJECT_ID}/locations/${REGION}/clusters/${CLUSTER_ID}/instances/primary"
echo ""
echo "Ephemeral AlloyDB Express ready:"
echo "  CLUSTER_ID=${CLUSTER_ID}"
echo "  INSTANCE_URI=${INSTANCE_URI}"
echo "Connect via AlloyDB Auth Proxy:"
echo "  alloydb-auth-proxy --psc --auto-iam-authn --port=5432 \"${INSTANCE_URI}\""

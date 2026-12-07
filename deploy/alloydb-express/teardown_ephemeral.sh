#!/usr/bin/env bash
set -euo pipefail

# Tear down an ephemeral AlloyDB Express security-sandbox cluster cleanly.
#
# Required env vars:
#   PROJECT_ID  — Dedicated security-sandbox GCP project ID
#   REGION      — AlloyDB Express region
#   CLUSTER_ID  — Ephemeral cluster ID to delete

: "${PROJECT_ID:?Set PROJECT_ID}"
: "${REGION:?Set REGION}"
: "${CLUSTER_ID:?Set CLUSTER_ID}"

echo "==> Deleting ephemeral AlloyDB Express cluster ${CLUSTER_ID} (and primary instance)..."
gcloud alloydb clusters delete "${CLUSTER_ID}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --force \
  --quiet

echo "Teardown complete for ${CLUSTER_ID}."

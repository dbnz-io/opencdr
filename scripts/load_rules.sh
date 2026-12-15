#!/usr/bin/env bash
# Compatibility entry point: content always goes through the guarded management API.
set -euo pipefail
STAGE=dev
REGION=us-east-1
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage) STAGE="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
if [[ -z "${OPENCDR_API_URL:-}" ]]; then
  export OPENCDR_API_URL
  OPENCDR_API_URL=$(aws ssm get-parameter --name "/opencdr-${STAGE}/api-url" --region "$REGION" --query Parameter.Value --output text)
fi
if [[ "${OPENCDR_AUTH_MODE:-}" != iam && -z "${OPENCDR_API_KEY:-}" ]]; then
  export OPENCDR_API_KEY
  OPENCDR_API_KEY=$(aws ssm get-parameter --name "/opencdr-${STAGE}/api-key" --region "$REGION" --with-decryption --query Parameter.Value --output text)
fi
exec "${PYTHON:-python3}" "$(dirname "$0")/opencdr.py" rules load "${ARGS[@]}"

#!/usr/bin/env bash
set -euo pipefail
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to generate a temporary local bootstrap token." >&2
  exit 1
fi
export AISF_DEMO_BOOTSTRAP_TOKEN="$(openssl rand -base64 32)"
printf 'Temporary local bootstrap token (paste into the demo pages):\n%s\n' "$AISF_DEMO_BOOTSTRAP_TOKEN"
echo "Starting AISecurityForALL demo on http://localhost:8080"
exec mvn -pl demo-app -am spring-boot:run

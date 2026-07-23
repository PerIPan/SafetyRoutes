#!/usr/bin/env bash
# Run the bundled Trivy scanner against this host and write a report for the wizard to ingest.
# Downloads the latest vulnerability DB on first run (cached in a Docker volume between runs).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p reports
echo "▸ Running bundled Trivy (first run downloads the latest vulnerability DB) …"
docker compose --profile scan run --rm trivy

echo
echo "✔ Report written to reports/sr-trivy-report.json"
echo "  Upload it in the wizard's 'Server packages' step → http://localhost:3000/new"

#!/usr/bin/env bash
set -euo pipefail

target_url="${1:?Usage: bash tools/run_zap_baseline.sh <target-url> [report-file]}"
report_file="${2:-zap-baseline.json}"

case "$report_file" in
  /*) echo "Use a report filename relative to the current directory." >&2; exit 2 ;;
esac

docker run --rm -t \
  -v "$PWD:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$target_url" -J "$report_file"

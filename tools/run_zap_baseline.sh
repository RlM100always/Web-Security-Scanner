#!/usr/bin/env bash
set -euo pipefail

target_url="${1:?Usage: bash tools/run_zap_baseline.sh <target-url> [report-file]}"
report_file="${2:-zap-baseline.json}"

case "$target_url" in
  http://*|https://*) ;;
  *) echo "Target must be an HTTP or HTTPS URL." >&2; exit 2 ;;
esac

case "$report_file" in
  ""|*/*|*..*) echo "Use a simple report filename in the current directory." >&2; exit 2 ;;
esac

# ZAP runs as an unprivileged container user. Give it a dedicated writable
# temporary mount, then copy the JSON report back to the caller's workspace.
work_dir="$(mktemp -d)"
cleanup() { rm -rf "$work_dir"; }
trap cleanup EXIT
chmod 0777 "$work_dir"

set +e
docker run --rm -t \
  -v "$work_dir:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$target_url" -J "$report_file"
status=$?
set -e

if [ -s "$work_dir/$report_file" ]; then
  cp "$work_dir/$report_file" "$report_file"
else
  echo "OWASP ZAP did not create the requested JSON report: $report_file" >&2
  # Exit 3 is reserved for a failed or incomplete ZAP run by the baseline tool.
  if [ "$status" -le 2 ]; then status=3; fi
fi

exit "$status"

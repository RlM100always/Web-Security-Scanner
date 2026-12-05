#!/usr/bin/env bash
set -euo pipefail

target_url="${1:?Usage: bash tools/run_zap_baseline.sh <demo-url> [report-file]}"
report_file="${2:-zap-baseline.json}"

case "$report_file" in
  ""|*/*|*..*) echo "Use a simple report filename in the current directory." >&2; exit 2 ;;
esac

# This runner is deliberately limited to the two built-in demo routes.
python3 - "$target_url" <<'PY'
import sys
from urllib.parse import urlsplit

target = urlsplit(sys.argv[1])
if (
    target.scheme != "https"
    or not target.hostname
    or target.path not in {"/lab-demo/secure", "/lab-demo/insecure"}
    or target.query
    or target.fragment
    or target.username
    or target.password
):
    raise SystemExit("Target must be an HTTPS built-in /lab-demo/secure or /lab-demo/insecure URL.")
PY

work_dir="$(mktemp -d)"
container_name="zap-demo-$$"
zap_port=8090
cleanup() {
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  rm -rf "$work_dir"
}
trap cleanup EXIT

# Start ZAP's API daemon. Unlike zap-baseline.py, this does not spider the
# entire host; it sends one GET request to the exact demo route and passively
# scans only that response.
docker run --rm --name "$container_name" --user zap \
  -p "127.0.0.1:$zap_port:$zap_port" \
  -v "$work_dir:/zap/wrk/:rw" \
  -d ghcr.io/zaproxy/zaproxy:stable \
  zap-x.sh -daemon -port "$zap_port" -host 0.0.0.0 \
  -config database.recoverylog=false \
  -config api.disablekey=true \
  -config api.addrs.addr.name=.* \
  -config api.addrs.addr.regex=true >/dev/null

api="http://127.0.0.1:$zap_port"
ready=0
for attempt in $(seq 1 60); do
  if curl --fail --silent --max-time 5 "$api/JSON/core/view/version/" > "$work_dir/version.json"; then
    ready=1
    break
  fi
  sleep 2
done

if [ "$ready" -ne 1 ]; then
  echo "OWASP ZAP API did not become ready." >&2
  docker logs "$container_name" >&2 || true
  exit 3
fi

# Do not follow redirects. The report must stay on the one requested demo URL.
curl --fail --silent --show-error --get \
  --data-urlencode "url=$target_url" \
  --data-urlencode "followRedirects=false" \
  "$api/JSON/core/action/accessUrl/" > "$work_dir/access.json"

# Wait for ZAP's passive scanner to finish processing that response.
complete=0
for attempt in $(seq 1 90); do
  records="$(curl --fail --silent --max-time 5 "$api/JSON/pscan/view/recordsToScan/" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["recordsToScan"]))')"
  if [ "$records" -eq 0 ]; then
    complete=1
    break
  fi
  sleep 2
done

if [ "$complete" -ne 1 ]; then
  echo "OWASP ZAP passive scan did not finish within 180 seconds." >&2
  exit 3
fi

curl --fail --silent --show-error "$api/OTHER/core/other/jsonreport/" > "$report_file"

# Validate the report and ensure no URL outside the requested demo route appears.
python3 - "$report_file" "$target_url" <<'PY'
import json
import sys
from urllib.parse import urlsplit

report_path, target_url = sys.argv[1:]
target = urlsplit(target_url)
with open(report_path, encoding="utf-8") as stream:
    report = json.load(stream)

sites = report.get("site")
if not isinstance(sites, list):
    raise SystemExit("ZAP returned an invalid JSON report (missing site list).")

unexpected = []
alert_count = 0
for site in sites:
    for alert in site.get("alerts", []):
        for instance in alert.get("instances", []):
            uri = instance.get("uri", "")
            parsed = urlsplit(uri)
            if parsed.netloc != target.netloc or parsed.path != target.path:
                unexpected.append(uri)
        alert_count += 1

if unexpected:
    print("ZAP report contains URLs outside the requested demo route:", file=sys.stderr)
    for uri in sorted(set(unexpected)):
        print(uri, file=sys.stderr)
    raise SystemExit(3)

print(f"ZAP passive scan completed for {target_url}: {alert_count} alert types.")
PY

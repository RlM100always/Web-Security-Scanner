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

work_dir="$(mktemp -d)"
cleanup() { rm -rf "$work_dir"; }
trap cleanup EXIT
chmod 0777 "$work_dir"

# Restrict the passive scan to the supplied demo path and its descendants.
target_regex="$(python3 - "$target_url" <<'PY'
import re
import sys
from urllib.parse import urlsplit, urlunsplit
from xml.sax.saxutils import escape

parsed = urlsplit(sys.argv[1])
if parsed.scheme not in {"http", "https"} or not parsed.hostname:
    raise SystemExit("Invalid HTTP(S) target URL")
base = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
print(escape("^" + re.escape(base) + r"(?:/.*)?(?:[?].*)?$"))
PY
)"

cat > "$work_dir/zap.context" <<EOF
<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<configuration>
  <context>
    <name>SentinelScope Demo</name>
    <desc>Restricts passive ZAP evaluation to the requested built-in demo path.</desc>
    <inscope>true</inscope>
    <incregexes>$target_regex</incregexes>
    <excregexes/>
    <tech/>
    <urlparser>
      <class>org.zaproxy.zap.model.StandardParameterParser</class>
      <config>{"kvps":"&amp;","kvs":"=","struct":[]}</config>
    </urlparser>
    <postparser>
      <class>org.zaproxy.zap.model.StandardParameterParser</class>
      <config>{"kvps":"&amp;","kvs":"=","struct":[]}</config>
    </postparser>
    <authentication>
      <type>0</type>
      <strategy>EACH_RESP</strategy>
      <pollurl/>
      <polldata/>
      <pollfreq>60</pollfreq>
      <pollunits>REQUESTS</pollunits>
    </authentication>
    <forceduser>-1</forceduser>
    <session><type>0</type></session>
    <authorization>
      <type>0</type>
      <basic><header/><body/><logic>AND</logic><code>-1</code></basic>
    </authorization>
  </context>
</configuration>
EOF

set +e
docker run --rm -t \
  -v "$work_dir:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$target_url" -n /zap/wrk/zap.context -J "$report_file"
status=$?
set -e

if [ -s "$work_dir/$report_file" ]; then
  cp "$work_dir/$report_file" "$report_file"
else
  echo "OWASP ZAP did not create the requested JSON report: $report_file" >&2
  # A missing report is an incomplete run and must fail the evaluation gate.
  if [ "$status" -le 2 ]; then status=3; fi
fi

exit "$status"

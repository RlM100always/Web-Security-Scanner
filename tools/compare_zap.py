#!/usr/bin/env python3
"""Compare SentinelScope demo findings with passive OWASP ZAP Baseline alerts.

The title mapping is intentionally conservative and requires human review.
"""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit


def load_json(path):
    try:
        with Path(path).open("r", encoding="utf-8-sig") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}


def map_alert(name):
    value = name.lower()
    if "content security policy" in value or "csp header" in value:
        return "header.content-security-policy"
    if "x-content-type-options" in value:
        return "header.x-content-type-options"
    if "x-frame-options" in value or "clickjacking" in value:
        return "header.frame"
    if "strict-transport-security" in value or "hsts" in value:
        return "header.strict-transport-security"
    if "referrer-policy" in value:
        return "header.referrer-policy"
    if "permissions-policy" in value:
        return "header.permissions-policy"
    if "httponly" in value:
        return "cookie.httponly"
    if "samesite" in value:
        return "cookie.samesite"
    if "secure flag" in value or "cookie no secure" in value:
        return "cookie.secure"
    if "x-powered-by" in value or ("server" in value and "version" in value):
        return "disclosure.server"
    if "suspicious comments" in value:
        return "disclosure.comments"
    return None


def in_target_scope(uri, target):
    """Keep only ZAP instances on the exact demo path or its child paths."""
    if not uri or not target:
        return False
    target_parts = urlsplit(target)
    uri_parts = urlsplit(uri)
    if not target_parts.scheme or uri_parts.scheme != target_parts.scheme:
        return False
    if uri_parts.netloc.lower() != target_parts.netloc.lower():
        return False
    prefix = target_parts.path.rstrip("/")
    path = uri_parts.path.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def zap_alerts(path, target):
    document = load_json(path)
    if not isinstance(document, dict) or not target:
        return []
    alerts = []
    for site in document.get("site", []) or []:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts", []) or []:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("alert") or alert.get("name") or "Unnamed ZAP alert")
            instances = [
                item for item in (alert.get("instances") or [])
                if isinstance(item, dict)
                and in_target_scope(str(item.get("uri") or item.get("url") or ""), target)
            ]
            if not instances:
                continue
            alerts.append({
                "name": name,
                "risk": alert.get("riskdesc") or alert.get("risk") or "Unknown",
                "plugin_id": str(alert.get("pluginid") or ""),
                "instance_count": len(instances),
                "url_examples": [
                    str(item.get("uri") or item.get("url") or "")
                    for item in instances[:3]
                ],
                "mapped_check_id": map_alert(name),
            })
    return alerts


def compare_mode(mode, evaluation, zap_path):
    scans = evaluation.get("scans") or {}
    scan = scans.get(mode) or {}
    scanner_findings = scan.get("findings") or []
    scanner_positive = {
        item.get("check_id")
        for item in scanner_findings
        if item.get("check_id") and item.get("status") in {"FAIL", "WARNING"}
    }
    target = scan.get("target")
    alerts = zap_alerts(zap_path, target)
    matched = []
    zap_only = []
    mapped_ids = set()

    for alert in alerts:
        check_id = alert["mapped_check_id"]
        if check_id:
            mapped_ids.add(check_id)
        if check_id and check_id in scanner_positive:
            matched.append(alert)
        else:
            zap_only.append(alert)

    scanner_only = sorted(scanner_positive - mapped_ids)
    return {
        "target": target,
        "zap_scope": "Exact fixture path and child paths only; other pages and static assets on the same host are excluded.",
        "scanner_positive_check_ids": sorted(scanner_positive),
        "zap_alerts": alerts,
        "matched_alerts": matched,
        "zap_only_alerts": zap_only,
        "scanner_only_check_ids": scanner_only,
        "summary": {
            "scanner_positive_checks": len(scanner_positive),
            "zap_alerts": len(alerts),
            "matched_alerts": len(matched),
            "zap_only_alerts": len(zap_only),
            "scanner_only_checks": len(scanner_only),
        },
    }


def main():
    if len(sys.argv) != 4:
        print(
            "Usage: python tools/compare_zap.py demo-evaluation.json zap-secure.json zap-insecure.json",
            file=sys.stderr,
        )
        return 2

    evaluation = load_json(sys.argv[1])
    if not isinstance(evaluation, dict):
        evaluation = {}
    report = {
        "method": "heuristic comparison by ZAP alert title",
        "review_required": True,
        "limitations": [
            "ZAP Baseline is a passive scan and does not perform the Lab-only active input probes.",
            "Alert-title mapping is approximate; review each alert, URL, evidence and confidence manually.",
            "A missing ZAP alert does not prove a SentinelScope finding is incorrect, and a match does not prove equivalent test coverage.",
        ],
        "secure": compare_mode("secure", evaluation, sys.argv[2]),
        "insecure": compare_mode("insecure", evaluation, sys.argv[3]),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

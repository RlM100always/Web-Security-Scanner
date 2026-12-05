#!/usr/bin/env python3
"""Repeatable evaluation of SentinelScope's built-in secure and insecure demo sites."""
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from app.scanner.engine import run_scan


BASE_URL = os.getenv("PUBLIC_APP_URL", "").rstrip("/")
ALLOW_PRIVATE = os.getenv("SCANNER_ALLOW_PRIVATE", "0") == "1"
MAX_SCAN_DURATION_MS = 60_000

PLANTED_CHECKS = {
    "header.content-security-policy",
    "header.x-content-type-options",
    "header.referrer-policy",
    "header.permissions-policy",
    "header.cross-origin-opener-policy",
    "header.cross-origin-resource-policy",
    "header.strict-transport-security",
    "header.frame",
    "cookie.secure",
    "cookie.httponly",
    "cookie.samesite",
    "forms.csrf",
    "forms.password_autocomplete",
    "disclosure.server",
    "disclosure.comments",
    "disclosure.verbose_errors",
    "disclosure.env_file",
    "disclosure.git_metadata",
    "input.reflected",
    "input.sql_error",
}


def main():
    if not BASE_URL.startswith("https://"):
        print("Set PUBLIC_APP_URL to the HTTPS origin of the deployed SentinelScope instance.", file=sys.stderr)
        return 2

    results = {}
    for mode in ("secure", "insecure"):
        target = BASE_URL + "/lab-demo/" + mode
        scan = run_scan(
            target,
            profile="lab",
            allow_private=ALLOW_PRIVATE,
            lab_demo_base_url=BASE_URL,
        )
        results[mode] = {
            "target": target,
            "duration_ms": scan.duration_ms,
            "pages_scanned": scan.pages_scanned,
            "score": scan.score,
            "findings": [
                {
                    "check_id": finding.check_id,
                    "status": finding.status,
                    "severity": finding.severity,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "standards": finding.standards,
                }
                for finding in scan.findings
            ],
        }

    detected = {
        finding["check_id"]
        for finding in results["insecure"]["findings"]
        if finding["check_id"] in PLANTED_CHECKS and finding["status"] in {"FAIL", "WARNING"}
    }
    false_negatives = sorted(PLANTED_CHECKS - detected)
    false_positives = sorted({
        finding["check_id"]
        for finding in results["secure"]["findings"]
        if finding["status"] in {"FAIL", "WARNING"}
    })
    tp = len(detected)
    fn = len(false_negatives)
    fp = len(false_positives)
    detection_rate = round((tp / (tp + fn)) * 100, 2) if tp + fn else 100.0
    precision = round((tp / (tp + fp)) * 100, 2) if tp + fp else 100.0
    secure_check_ids = {finding["check_id"] for finding in results["secure"]["findings"]}
    false_positive_rate = round((fp / len(secure_check_ids)) * 100, 2) if secure_check_ids else 0.0
    duration_target = all(
        int(results[mode]["duration_ms"]) <= MAX_SCAN_DURATION_MS
        for mode in ("secure", "insecure")
    )

    report = {
        "method": "controlled built-in demo evaluation",
        "ground_truth_check_ids": sorted(PLANTED_CHECKS),
        "planted_check_count": len(PLANTED_CHECKS),
        "true_positives": tp,
        "detected_check_ids": sorted(detected),
        "false_negatives": fn,
        "false_negative_check_ids": false_negatives,
        "false_positives": fp,
        "false_positive_check_ids": false_positives,
        "false_positive_rate_percent": false_positive_rate,
        "detection_rate_percent": detection_rate,
        "precision_percent": precision,
        "scan_duration_target_seconds": 60,
        "scan_duration_target_met": duration_target,
        "proposal_targets": {
            "detection_rate_at_least_90_percent": detection_rate >= 90,
            "secure_site_false_positives_at_most_1": fp <= 1,
            "each_demo_scan_within_60_seconds": duration_target,
        },
        "interpretation": (
            "Duration is measured on the small built-in fixtures. It does not establish "
            "performance for larger sites or authenticated user journeys."
        ),
        "scans": results,
    }
    print(json.dumps(report, indent=2))
    return 0 if detection_rate >= 90 and fp <= 1 and duration_target else 1


if __name__ == "__main__":
    raise SystemExit(main())

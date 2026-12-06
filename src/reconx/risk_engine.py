import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

PRIORITY = {
    "FAIL": "ACTION",
    "REVIEW": "REVIEW",
    "UNKNOWN": "VERIFY",
    "PRESENT": "VERIFY",
    "PASS": "NONE",
    "INFO": "NONE",
}

ORDER = ["ACTION", "REVIEW", "VERIFY", "NONE"]


def merge(records, key, entry, source):
    if key not in records:
        records[key] = {**entry, "sources": [source]}
        return

    existing = records[key]

    previous = {
        k: v for k, v in existing.items()
        if k != "sources"
    }

    if previous != entry:
        raise ValueError(
            f"Conflicting records for {key}. "
            "Use one current assessment per target."
        )

    if source not in existing["sources"]:
        existing["sources"].append(source)


def build_assessment(filenames):
    controls = {}
    candidates = {}
    inventories = []
    sources = []
    seen = set()

    for filename in filenames:
        path = Path(filename).resolve()

        if path in seen:
            continue

        seen.add(path)
        source = str(path)

        data = json.loads(
            path.read_text(encoding="utf-8")
        )

        if not isinstance(data, dict):
            raise ValueError(f"Invalid report: {path.name}")

        if "checks" in data and "target" in data:

            for check in data["checks"]:
                status = check["status"]

                if status not in PRIORITY:
                    raise ValueError(
                        f"Unknown status: {status}"
                    )

                entry = {
                    "target": data["target"],
                    "id": check["id"],
                    "status": status,
                    "priority": PRIORITY[status],
                    "evidence": check["evidence"],
                    "recommendation": check["recommendation"]
                }

                merge(
                    controls,
                    (entry["target"], entry["id"]),
                    entry,
                    source
                )

        elif "cpe" in data and "findings" in data:

            for finding in data["findings"]:
                cvss = finding["cvss"]
                score = cvss.get("score")

                if score is not None and (
                    isinstance(score, bool)
                    or not isinstance(score, (int, float))
                    or not 0 <= score <= 10
                ):
                    raise ValueError(
                        "Invalid published CVSS score"
                    )

                entry = {
                    "cpe": data["cpe"],
                    "id": finding["id"],
                    "cvss": cvss,
                    "status": "POTENTIAL MATCH",
                    "description": finding["description"],
                    "reference": finding["reference"]
                }

                merge(
                    candidates,
                    (entry["cpe"], entry["id"]),
                    entry,
                    source
                )

        elif "hosts" in data and "open_ports" in data:

            inventories.append({
                "source": source,
                "total_hosts": data["total_hosts"],
                "open_ports": data["open_ports"]
            })

        else:
            raise ValueError(
                f"Unsupported report: {path.name}"
            )

        sources.append({
            "file": source,
            "timestamp": data.get("timestamp")
        })

    checks = sorted(
        controls.values(),
        key=lambda item: (
            ORDER.index(item["priority"]),
            item["target"],
            item["id"]
        )
    )

    cves = sorted(
        candidates.values(),
        key=lambda item: (
            item["cvss"]["score"]
            if item["cvss"].get("score") is not None
            else -1
        ),
        reverse=True
    )

    return {
        "type": "reconx-assessment",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sources": sources,
        "summary": {
            "control_checks": len(checks),
            "status_counts": dict(
                Counter(c["status"] for c in checks)
            ),
            "priority_counts": dict(
                Counter(c["priority"] for c in checks)
            ),
            "cve_candidates": len(cves),
            "inventory_reports": len(inventories)
        },
        "checks": checks,
        "cve_candidates": cves,
        "inventories": inventories
    }


def display_risk(report):
    summary = report["summary"]

    print("\n======= RECONX SECURITY ASSESSMENT =======")
    print("Source reports:", len(report["sources"]))
    print("Unique control checks:", summary["control_checks"])

    print("\nLocal control priorities:")

    for priority in ORDER:
        count = summary["priority_counts"].get(priority, 0)
        print(f"  {priority}: {count}")

    print("\n======= REMEDIATION / VALIDATION QUEUE =======")

    for check in report["checks"]:
        if check["priority"] == "NONE":
            continue

        print(
            f'\n[{check["priority"]}] {check["id"]} '
            f'| {check["status"]}'
        )

        print("Target:", check["target"])
        print("Evidence:", check["evidence"])
        print("Next step:", check["recommendation"])

    print("\n======= REFERENCE CVE INTELLIGENCE =======")
    print("Potential matches:", summary["cve_candidates"])

    for cve in report["cve_candidates"][:5]:
        score = cve["cvss"].get("score")

        print(
            f'{cve["id"]} | CVSS: {score} '
            f'| {cve["cvss"].get("severity", "UNKNOWN")}'
        )

    print("CVE matches do not establish installed software.")
    print("Open ports do not establish vulnerabilities.")
    print("\n[+] Unified assessment completed.")

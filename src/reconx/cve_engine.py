import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def validate_cpe(cpe):
    parts = cpe.split(":")

    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        raise ValueError("Enter a valid CPE 2.3 identifier.")

    if parts[2] not in ("a", "o", "h"):
        raise ValueError("Invalid CPE product type.")

    for part in parts[3:6]:
        if not part or part == "-" or any(
            char in part for char in "*?\\"
        ):
            raise ValueError(
                "Vendor, product and version must be specific."
            )


def review_inventory(filename):
    report = json.loads(
        Path(filename).read_text(encoding="utf-8")
    )

    services = []

    for host in report["hosts"]:
        for port in host["ports"]:
            if port["state"] != "open":
                continue

            services.append({
                "host": ", ".join(host["addresses"]),
                "port": port["port"],
                "service": port["service"],
                "product": port["product"],
                "reported_version": port["version"],
                "status": "IDENTITY VERIFICATION REQUIRED"
            })

    return {
        "source": filename,
        "services": services
    }


def extract_cvss(cve):
    metrics = cve.get("metrics", {})

    for key in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30"
    ):
        entries = metrics.get(key, [])

        if entries:
            metric = next(
                (m for m in entries
                 if m.get("source") == "nvd@nist.gov"),
                next(
                    (m for m in entries
                     if m.get("type") == "Primary"),
                    entries[0]
                )
            )

            data = metric.get("cvssData", {})

            return {
                "score": data.get("baseScore"),
                "severity": data.get(
                    "baseSeverity", "UNKNOWN"
                ),
                "version": data.get("version"),
                "source": metric.get("source")
            }

    return {
        "score": None,
        "severity": "UNSCORED",
        "version": None,
        "source": None
    }


def lookup_cves(cpe):
    validate_cpe(cpe)

    query = urlencode({
        "cpeName": cpe,
        "resultsPerPage": 100
    })

    url = f"{NVD_API}?{query}&isVulnerable"

    request = Request(
        url,
        headers={"User-Agent": "ReconX/0.1.0"}
    )

    print("[*] Retrieving NVD vulnerability records...")

    try:
        with urlopen(request, timeout=30) as response:
            data = json.load(response)

    except HTTPError as error:
        raise ValueError(
            f"NVD API returned HTTP {error.code}. "
            "Check access or try again later."
        ) from error

    except URLError as error:
        raise ValueError(
            f"Unable to connect to NVD: {error.reason}"
        ) from error

    if "totalResults" not in data or "vulnerabilities" not in data:
        raise ValueError("Unexpected NVD response.")

    findings = []

    for item in data["vulnerabilities"]:
        cve = item["cve"]

        if cve.get("vulnStatus") == "Rejected":
            continue

        description = next(
            (
                d["value"]
                for d in cve.get("descriptions", [])
                if d["lang"] == "en"
            ),
            "Description unavailable"
        )

        findings.append({
            "id": cve["id"],
            "description": description,
            "cvss": extract_cvss(cve),
            "status": "POTENTIAL MATCH",
            "reference": (
                "https://nvd.nist.gov/vuln/detail/"
                + cve["id"]
            )
        })

    findings.sort(
        key=lambda f: (
            f["cvss"]["score"]
            if f["cvss"]["score"] is not None
            else -1
        ),
        reverse=True
    )

    return {
        "source": "NIST National Vulnerability Database",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cpe": cpe,
        "total_results": data["totalResults"],
        "returned_records": len(data["vulnerabilities"]),
        "findings": findings,
        "verification": "MANUAL VALIDATION REQUIRED"
    }


def display_cves(report):
    if "services" in report:
        print("\n======= SERVICE IDENTITY REVIEW =======")

        for service in report["services"]:
            print(
                f'\nHost: {service["host"]}'
                f'\nPort: {service["port"]}'
                f'\nProduct: {service["product"]}'
                f'\nReported version: {service["reported_version"]}'
                f'\nStatus: {service["status"]}'
            )

        return

    print("\n======= CVE INTELLIGENCE =======")
    print("CPE:", report["cpe"])
    print("-" * 50)

    for finding in report["findings"]:
        cvss = finding["cvss"]
        score = cvss["score"]

        if score is None:
            score = "N/A"

        print(
            f'{finding["id"]} | '
            f'{cvss["severity"]} | '
            f'CVSS: {score} | '
            f'{finding["status"]}'
        )

    print("-" * 50)
    print("Total NVD results:", report["total_results"])
    print("Records analyzed:", report["returned_records"])

    if report["total_results"] > report["returned_records"]:
        print("[!] Partial results: first page only.")

    print("[!] Matches require manual verification.")
    print("[+] CVE intelligence analysis completed.")

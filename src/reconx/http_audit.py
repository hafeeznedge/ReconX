import http.client
import ssl
import time
from datetime import datetime, timezone


def add_check(report, check_id, status, evidence, recommendation):
    report["checks"].append({
        "id": check_id,
        "status": status,
        "evidence": evidence,
        "recommendation": recommendation
    })


def analyze_headers(report, headers):
    content_type = headers.get("content-type", "")
    csp = headers.get("content-security-policy", "")
    frame = headers.get("x-frame-options", "")
    nosniff = headers.get("x-content-type-options", "")
    referrer = headers.get("referrer-policy", "")

    add_check(
        report,
        "HTTP-001",
        "PASS" if nosniff.lower() == "nosniff" else "REVIEW",
        nosniff or "X-Content-Type-Options missing",
        "Configure X-Content-Type-Options: nosniff."
    )

    if "text/html" in content_type.lower():
        add_check(
            report,
            "HTTP-002",
            "PRESENT" if csp else "REVIEW",
            csp or "Content-Security-Policy missing",
            "Configure and validate a restrictive CSP."
        )

        frame_directive = any(
            part.strip().lower().startswith("frame-ancestors ")
            for part in csp.split(";")
        )

        frame_present = (
            frame_directive or
            frame.upper() in ("DENY", "SAMEORIGIN")
        )

        add_check(
            report,
            "HTTP-003",
            "PRESENT" if frame_present else "REVIEW",
            "Framing policy present" if frame_present
            else "No recognized framing policy",
            "Configure an appropriate frame-ancestors policy."
        )

        approved = (
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin"
        )

        add_check(
            report,
            "HTTP-004",
            "PASS" if referrer.lower() in approved else "REVIEW",
            referrer or "Referrer-Policy missing",
            "Configure an explicit privacy-preserving policy."
        )


def audit_service(port, use_tls=False, ca_file=None):
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port number.")

    if ca_file and not use_tls:
        raise ValueError("--ca requires --tls.")

    host = "127.0.0.1"
    scheme = "https" if use_tls else "http"

    report = {
        "target": f"{scheme}://{host}:{port}/",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope": "Local lab only",
        "http_status": None,
        "headers": {},
        "tls": {},
        "checks": []
    }

    if use_tls:
        context = ssl.create_default_context(
            cafile=ca_file
        )

        context.minimum_version = ssl.TLSVersion.TLSv1_2

        connection = http.client.HTTPSConnection(
            host,
            port,
            context=context,
            timeout=10
        )
    else:
        connection = http.client.HTTPConnection(
            host,
            port,
            timeout=10
        )

    try:
        connection.connect()

        if use_tls:
            sock = connection.sock
            cert = sock.getpeercert()
            cipher = sock.cipher()

            expiry = ssl.cert_time_to_seconds(
                cert["notAfter"]
            )

            days_left = int(
                (expiry - time.time()) / 86400
            )

            report["tls"] = {
                "verified": True,
                "protocol": sock.version(),
                "cipher": cipher[0],
                "certificate_expiry": cert["notAfter"],
                "days_remaining": days_left
            }

            add_check(
                report,
                "TLS-001",
                "PASS",
                "Certificate and identity verified",
                "Maintain a trusted certificate."
            )

            add_check(
                report,
                "TLS-002",
                "REVIEW" if days_left <= 30 else "PASS",
                f"Certificate expires in {days_left} days",
                "Renew the certificate before expiration."
            )

        else:
            add_check(
                report,
                "TLS-001",
                "INFO",
                "Plain HTTP connection",
                "Use HTTPS for production services."
            )

        connection.request(
            "GET",
            "/",
            headers={"User-Agent": "ReconX/0.1.0"}
        )

        response = connection.getresponse()
        report["http_status"] = response.status

        selected = [
            "content-type",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "strict-transport-security"
        ]

        for name in selected:
            value = response.getheader(name)

            if value is not None:
                report["headers"][name] = value

        analyze_headers(report, report["headers"])

    except ssl.SSLCertVerificationError as error:
        report["tls"] = {"verified": False}

        add_check(
            report,
            "TLS-001",
            "FAIL",
            str(error),
            "Check certificate trust, identity and expiry."
        )

    finally:
        connection.close()

    return report


def display_audit(report):
    print("\n======= HTTP / TLS SECURITY AUDIT =======")
    print("Target:", report["target"])
    print("HTTP Status:", report["http_status"])

    if report["tls"]:
        print("\nTLS Information:")

        for key, value in report["tls"].items():
            print(f"  {key}: {value}")

    print("\nSecurity Checks:")
    print("-" * 55)

    for check in report["checks"]:
        print(f'\n[{check["status"]}] {check["id"]}')
        print("Evidence:", check["evidence"])
        print("Recommendation:", check["recommendation"])

    print("\n======= AUDIT SUMMARY =======")

    for status in ["PASS", "PRESENT", "REVIEW", "FAIL", "INFO"]:
        count = sum(
            check["status"] == status
            for check in report["checks"]
        )

        print(f"{status}: {count}")

    print("\n[+] Security audit completed.")

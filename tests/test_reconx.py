import io
import json
import unittest
import tempfile
import subprocess
import sys
import threading

from pathlib import Path
from unittest.mock import patch
from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer
)

from reconx.inventory import parse_inventory
from reconx.cve_engine import validate_cpe, lookup_cves
from reconx.http_audit import audit_service
from reconx.linux_audit import file_status
from reconx.risk_engine import build_assessment
from reconx.history import (
    add_assessment,
    compare_assessments,
    classify_change
)
from reconx.pdf_report import generate_pdf


CPE = "cpe:2.3:a:example:demo:1.0:*:*:*:*:*:*:*"


class LabHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def log_message(self, *args):
        pass


class ReconXTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_json(self, name, data):
        path = self.folder / name
        path.write_text(json.dumps(data))
        return path

    def control_report(self, status, day=1):
        return {
            "target": "local-test-host",
            "scope": "Local test",
            "timestamp": f"2026-01-{day:02d}T10:00:00+00:00",
            "checks": [
                {
                    "id": "TEST-001",
                    "status": status,
                    "evidence": "Synthetic test evidence",
                    "recommendation": "Review test control"
                }
            ]
        }

    def test_inventory_valid_xml(self):
        path = self.folder / "scan.xml"

        path.write_text("""
        <nmaprun scanner="nmap">
          <host>
            <status state="up"/>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="8765">
                <state state="open"/>
                <service name="http"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """)

        result = parse_inventory(path)

        self.assertEqual(result["total_hosts"], 1)
        self.assertEqual(result["open_ports"], 1)

    def test_inventory_invalid_xml(self):
        path = self.folder / "invalid.xml"
        path.write_text("<invalid>")

        with self.assertRaises(ValueError):
            parse_inventory(path)

    def test_inventory_rejects_entities(self):
        path = self.folder / "entity.xml"

        path.write_text("""
        <!DOCTYPE nmaprun [
          <!ENTITY test "Synthetic entity">
        ]>
        <nmaprun>&test;</nmaprun>
        """)

        with self.assertRaises(ValueError):
            parse_inventory(path)

    def test_inventory_size_limit(self):
        path = self.folder / "large.xml"
        path.write_bytes(b"x" * (5 * 1024 * 1024 + 1))

        with self.assertRaises(ValueError):
            parse_inventory(path)

    def test_cpe_validation(self):
        validate_cpe(CPE)

        with self.assertRaises(ValueError):
            validate_cpe("invalid")

    def test_cve_api_processing(self):
        response = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-TEST",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "Synthetic test record"
                            }
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "source": "nvd@nist.gov",
                                    "type": "Primary",
                                    "cvssData": {
                                        "version": "3.1",
                                        "baseScore": 7.5,
                                        "baseSeverity": "HIGH"
                                    }
                                }
                            ]
                        }
                    }
                }
            ]
        }

        fake_response = io.BytesIO(
            json.dumps(response).encode()
        )

        with patch(
            "reconx.cve_engine.urlopen",
            return_value=fake_response
        ):
            result = lookup_cves(CPE)

        self.assertEqual(result["findings"][0]["cvss"]["score"], 7.5)
        self.assertEqual(
            result["findings"][0]["status"],
            "POTENTIAL MATCH"
        )

    def test_http_security_audit(self):
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            LabHandler
        )

        thread = threading.Thread(
            target=server.serve_forever,
            daemon=True
        )

        thread.start()

        try:
            report = audit_service(server.server_port)

            checks = {
                c["id"]: c["status"]
                for c in report["checks"]
            }

            self.assertEqual(report["http_status"], 200)
            self.assertEqual(checks["HTTP-001"], "PASS")
            self.assertEqual(checks["HTTP-002"], "REVIEW")

        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_http_invalid_port(self):
        with self.assertRaises(ValueError):
            audit_service(70000)

    def test_linux_permissions(self):
        self.assertEqual(file_status(0o644, 0), "PASS")
        self.assertEqual(file_status(0o666, 0), "REVIEW")
        self.assertEqual(file_status(0o644, 1000), "REVIEW")
        self.assertEqual(file_status(0o640, 0, True), "PASS")
        self.assertEqual(file_status(0o644, 0, True), "REVIEW")

    def test_risk_deduplication(self):
        path = self.write_json(
            "audit.json",
            self.control_report("REVIEW")
        )

        result = build_assessment([path, path])

        self.assertEqual(result["summary"]["control_checks"], 1)

    def test_risk_conflict_detection(self):
        before = self.write_json(
            "before.json",
            self.control_report("REVIEW")
        )

        after = self.write_json(
            "after.json",
            self.control_report("PASS")
        )

        with self.assertRaises(ValueError):
            build_assessment([before, after])

    def test_history_and_retesting(self):
        db = self.folder / "test.db"

        before = self.write_json(
            "before.json",
            self.control_report("REVIEW", 1)
        )

        after = self.write_json(
            "after.json",
            self.control_report("PASS", 2)
        )

        first = add_assessment(before, "Baseline", db)
        second = add_assessment(after, "Retest", db)

        duplicate = add_assessment(before, "Duplicate", db)

        self.assertEqual(first, duplicate)

        result = compare_assessments(first, second, db)

        self.assertEqual(result["summary"]["IMPROVED"], 1)

    def test_remediation_classification(self):
        self.assertEqual(
            classify_change("PASS", "FAIL"),
            "REGRESSION"
        )

        self.assertEqual(
            classify_change("UNKNOWN", "PASS"),
            "INCONCLUSIVE"
        )

        self.assertEqual(
            classify_change("REVIEW", "PRESENT"),
            "IMPROVED_PENDING_VALIDATION"
        )

        self.assertEqual(
            classify_change("PASS", None),
            "NOT_RETESTED"
        )

    def test_pdf_generation(self):
        source = self.write_json(
            "audit.json",
            self.control_report("REVIEW")
        )

        assessment = build_assessment([source])

        path = self.write_json(
            "assessment.json",
            assessment
        )

        output = self.folder / "test-report.pdf"

        generate_pdf(path, output, "Test Analyst")

        self.assertTrue(output.exists())
        self.assertTrue(output.read_bytes().startswith(b"%PDF-"))

    def test_cli_help(self):
        result = subprocess.run(
            [sys.executable, "-m", "reconx.cli", "--help"],
            capture_output=True,
            text=True,
            timeout=15
        )

        self.assertEqual(result.returncode, 0)

        for command in [
            "doctor", "inventory", "cve",
            "audit", "linux", "risk",
            "report", "history", "compare"
        ]:
            self.assertIn(command, result.stdout)

    def test_cli_missing_file(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "reconx.cli",
                "inventory",
                str(self.folder / "missing.xml")
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()

import json
import sqlite3
import hashlib

from pathlib import Path
from datetime import datetime
from collections import Counter
from contextlib import contextmanager, closing

DB_PATH = Path("reports/reconx-history.db")

VALID_STATUSES = {
    "PASS", "FAIL", "PRESENT",
    "REVIEW", "UNKNOWN", "INFO"
}


@contextmanager
def database(path=DB_PATH):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(path)) as conn:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    target TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    checksum TEXT UNIQUE NOT NULL,
                    report_json TEXT NOT NULL
                )
            """)

            yield conn


def get_checks(report):
    if not isinstance(report, dict):
        raise ValueError("Invalid assessment report.")

    if not isinstance(report.get("target"), str):
        raise ValueError("Missing assessment target.")

    if not isinstance(report.get("checks"), list):
        raise ValueError("Missing security checks.")

    checks = {}

    for check in report["checks"]:
        check_id = check["id"]

        if check_id in checks:
            raise ValueError("Duplicate control ID.")

        if check["status"] not in VALID_STATUSES:
            raise ValueError("Unknown control status.")

        checks[check_id] = check

    return checks


def report_time(report):
    timestamp = datetime.fromisoformat(
        report["timestamp"]
    )

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must include timezone.")

    return timestamp


def add_assessment(filename, label, db=DB_PATH):
    report = json.loads(
        Path(filename).read_text(encoding="utf-8")
    )

    get_checks(report)
    report_time(report)

    payload = json.dumps(
        report,
        sort_keys=True,
        ensure_ascii=True
    )

    checksum = hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()

    with database(db) as conn:
        existing = conn.execute(
            "SELECT id FROM assessments WHERE checksum = ?",
            (checksum,)
        ).fetchone()

        if existing:
            print("[!] Assessment already stored.")
            return existing[0]

        cursor = conn.execute("""
            INSERT INTO assessments
            (label, target, timestamp, checksum, report_json)
            VALUES (?, ?, ?, ?, ?)
        """, (
            label,
            report["target"],
            report["timestamp"],
            checksum,
            payload
        ))

        return cursor.lastrowid


def list_assessments(db=DB_PATH):
    with database(db) as conn:
        return conn.execute("""
            SELECT id, label, target, timestamp
            FROM assessments
            ORDER BY id
        """).fetchall()


def display_history():
    print("\n======= ASSESSMENT HISTORY =======")

    records = list_assessments()

    if not records:
        print("No assessments stored.")
        return

    for record in records:
        print(f"\nAssessment ID: {record[0]}")
        print(f"Label: {record[1]}")
        print(f"Target: {record[2]}")
        print(f"Timestamp: {record[3]}")

    print("\nTotal assessments:", len(records))


def classify_change(before, after):
    if before is None:
        return "NEW_CHECK"

    if after is None:
        return "NOT_RETESTED"

    if "UNKNOWN" in (before, after):
        return "INCONCLUSIVE"

    if before == after:
        return "UNCHANGED"

    if before in ("FAIL", "REVIEW"):
        if after == "PASS":
            return "IMPROVED"

        if after == "PRESENT":
            return "IMPROVED_PENDING_VALIDATION"

    if before in ("PASS", "PRESENT"):
        if after in ("FAIL", "REVIEW"):
            return "REGRESSION"

    return "CHANGED"


def compare_assessments(before_id, after_id, db=DB_PATH):
    with database(db) as conn:
        records = []

        for assessment_id in (before_id, after_id):
            record = conn.execute("""
                SELECT label, report_json
                FROM assessments
                WHERE id = ?
            """, (assessment_id,)).fetchone()

            if record is None:
                raise ValueError(
                    f"Assessment {assessment_id} not found."
                )

            records.append(record)

    before = json.loads(records[0][1])
    after = json.loads(records[1][1])

    if before["target"] != after["target"]:
        raise ValueError("Assessment targets must match.")

    if before.get("scope") != after.get("scope"):
        raise ValueError("Assessment scopes must match.")

    if report_time(after) < report_time(before):
        raise ValueError("Retest predates the baseline.")

    old_checks = get_checks(before)
    new_checks = get_checks(after)

    changes = []

    for check_id in sorted(
        set(old_checks) | set(new_checks)
    ):
        old = old_checks.get(check_id, {})
        new = new_checks.get(check_id, {})

        old_status = old.get("status")
        new_status = new.get("status")

        changes.append({
            "id": check_id,
            "before": old_status,
            "after": new_status,
            "change": classify_change(
                old_status,
                new_status
            ),
            "before_evidence": old.get("evidence"),
            "after_evidence": new.get("evidence")
        })

    summary = dict(
        Counter(item["change"] for item in changes)
    )

    return {
        "type": "reconx-retest",
        "target": before["target"],
        "baseline_id": before_id,
        "retest_id": after_id,
        "baseline_label": records[0][0],
        "retest_label": records[1][0],
        "baseline_timestamp": before["timestamp"],
        "retest_timestamp": after["timestamp"],
        "summary": summary,
        "changes": changes
    }


def display_comparison(report):
    print("\n======= REMEDIATION RETEST =======")
    print("Target:", report["target"])
    print("Baseline:", report["baseline_label"])
    print("Retest:", report["retest_label"])

    print("\nControl changes:")
    print("-" * 55)

    for item in report["changes"]:
        print(
            f'{item["id"]} | '
            f'{item["before"]} -> {item["after"]} | '
            f'{item["change"]}'
        )

    print("\n======= RETEST SUMMARY =======")

    for status, count in report["summary"].items():
        print(f"{status}: {count}")

    print("\n[+] Remediation comparison completed.")

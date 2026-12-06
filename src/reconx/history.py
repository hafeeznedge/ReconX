"""Local assessment snapshots and evidence-based control retests."""
import hashlib
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path('evidence/history.db')
MAX_BYTES = 20 * 1024 * 1024
STATUSES = {'PASS', 'PRESENT', 'REVIEW', 'FAIL', 'UNKNOWN', 'INFO'}
RANK = {'PASS': 0, 'PRESENT': 1, 'REVIEW': 2, 'FAIL': 3}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_report(filename):
    path = Path(filename)
    with path.open('rb') as stream:
        content = stream.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError('Report exceeds the 20 MB limit.')
    report = json.loads(content)
    report_kind(report)
    return report


def report_kind(report):
    if not isinstance(report, dict):
        raise ValueError('Expected a JSON object.')
    if (report.get('type') == 'reconx-assessment'
            and isinstance(report.get('summary'), dict)
            and isinstance(report.get('checks'), list)):
        return 'unified'
    if isinstance(report.get('checks'), list) and isinstance(report.get('target'), str):
        return 'control-audit'
    if isinstance(report.get('cpe'), str) and isinstance(report.get('findings'), list):
        return 'cve-reference'
    if isinstance(report.get('hosts'), list) and 'open_ports' in report:
        return 'inventory'
    if report.get('type') == 'reconx-retest' and isinstance(report.get('changes'), list):
        return 'retest'
    raise ValueError('Unsupported ReconX report format.')


@contextmanager
def database(path=DB_PATH):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    with closing(sqlite3.connect(path, timeout=5)) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            connection.execute('''CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY,
                saved_at TEXT NOT NULL,
                kind TEXT NOT NULL,
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                sha256 TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL
            )''')
            yield connection


def save_snapshot(filename, db_path=DB_PATH):
    report = load_report(filename)
    kind = report_kind(report)
    payload = json.dumps(report, sort_keys=True, ensure_ascii=True,
                         separators=(',', ':'), allow_nan=False)
    digest = hashlib.sha256(payload.encode('utf-8')).hexdigest()
    target = str(report.get('target') or report.get('cpe') or 'multiple / unspecified')
    with database(db_path) as db:
        result = db.execute('''INSERT INTO assessments
            (saved_at, kind, source, target, sha256, payload)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO NOTHING''',
            (utc_now(), kind, Path(filename).name, target, digest, payload))
        row = db.execute('SELECT id FROM assessments WHERE sha256 = ?', (digest,)).fetchone()
        return row['id'], result.rowcount == 1


def list_snapshots(db_path=DB_PATH):
    with database(db_path) as db:
        return [dict(row) for row in db.execute('''SELECT id, saved_at, kind, source, target
            FROM assessments ORDER BY id DESC''')]


def get_snapshot(snapshot_id, db_path=DB_PATH):
    with database(db_path) as db:
        row = db.execute('SELECT * FROM assessments WHERE id = ?', (snapshot_id,)).fetchone()
    if row is None:
        raise ValueError(f'Assessment ID {snapshot_id} not found.')
    payload = row['payload']
    if hashlib.sha256(payload.encode('utf-8')).hexdigest() != row['sha256']:
        raise ValueError('Stored snapshot checksum mismatch.')
    metadata = {key: row[key] for key in row.keys() if key != 'payload'}
    return metadata, json.loads(payload)


def display_history(rows):
    print('\n======= RECONX ASSESSMENT HISTORY =======')
    if not rows:
        print('No saved assessments yet.')
    for row in rows:
        print(f'ID: {row["id"]} | {row["kind"]} | {row["saved_at"]}')
        print(f'  Source: {row["source"]} | Target: {row["target"]}')
    print(f'Total saved assessments: {len(rows)}')


def control_index(report):
    if report_kind(report) != 'control-audit':
        raise ValueError('Retest comparison requires two individual control-audit reports.')
    checks = {}
    for item in report['checks']:
        if not isinstance(item, dict):
            raise ValueError('Invalid control check.')
        check_id = item.get('id')
        status = item.get('status')
        if not isinstance(check_id, str) or not check_id or status not in STATUSES:
            raise ValueError('Invalid check ID or status.')
        if check_id in checks:
            raise ValueError(f'Duplicate check ID: {check_id}')
        checks[check_id] = item
    return checks


def audit_time(report):
    value = report.get('timestamp')
    if not isinstance(value, str):
        raise ValueError('Audit timestamp missing.')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Audit timestamp must include a timezone.')
    return parsed


def compare_reports(before, after):
    left, right = control_index(before), control_index(after)
    if before['target'] != after['target']:
        raise ValueError('Targets differ; compare the same lab service or local host.')
    if audit_time(before) > audit_time(after):
        raise ValueError('Before report is newer than after report.')
    changes = []
    for check_id in sorted(left.keys() | right.keys()):
        old, new = left.get(check_id), right.get(check_id)
        old_status = old['status'] if old else None
        new_status = new['status'] if new else None
        if old is None:
            result = 'NEW_CHECK'
        elif new is None:
            result = 'MISSING_CHECK'
        elif old_status == new_status:
            result = 'UNCHANGED'
        elif old_status not in RANK or new_status not in RANK:
            result = 'VERIFY'
        elif RANK[new_status] < RANK[old_status]:
            result = 'IMPROVED'
        else:
            result = 'WORSENED'
        changes.append({
            'id': check_id, 'before': old_status, 'after': new_status,
            'result': result,
            'before_evidence': old.get('evidence') if old else None,
            'after_evidence': new.get('evidence') if new else None,
            'recommendation': new.get('recommendation') if new else None
        })
    counts = Counter(item['result'] for item in changes)
    return {
        'type': 'reconx-retest', 'timestamp': utc_now(),
        'target': before['target'],
        'before_timestamp': before['timestamp'], 'after_timestamp': after['timestamp'],
        'summary': {key: counts[key] for key in ('IMPROVED', 'WORSENED', 'UNCHANGED', 'VERIFY', 'NEW_CHECK', 'MISSING_CHECK')},
        'changes': changes,
        'limitations': 'Status transitions only; PRESENT is not a verified fix. Missing or UNKNOWN checks do not establish remediation. Confirm the same system and scope.'
    }


def compare_files(before_path, after_path):
    return compare_reports(load_report(before_path), load_report(after_path))


def display_comparison(report):
    print('\n======= RECONX REMEDIATION RETEST =======')
    print('Target:', report['target'])
    for change in report['changes']:
        print(f'[{change["result"]}] {change["id"]}: '
              f'{change["before"] or "NOT OBSERVED"} -> {change["after"] or "NOT OBSERVED"}')
    print('\nSummary:')
    for name, count in report['summary'].items():
        print(f'  {name}: {count}')
    print(report['limitations'])


def export_json(report, filename):
    path = Path(filename)
    if path.suffix.lower() != '.json':
        raise ValueError('Choose a .json output file.')
    if path.exists():
        raise ValueError(f'Output already exists: {path}. Choose a new filename.')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=4, ensure_ascii=True, allow_nan=False)
        stream.write('\n')
    print(f'[+] JSON report saved: {path}')

import json
import tempfile
import unittest
from pathlib import Path
from reconx.history import (save_snapshot, list_snapshots, get_snapshot,
                            compare_reports)


def audit(status, timestamp='2026-01-01T00:00:00+00:00', target='lab'):
    return {'target': target, 'timestamp': timestamp,
            'checks': [{'id': 'TEST-001', 'status': status, 'evidence': status}]}


class HistoryTests(unittest.TestCase):
    def test_save_list_and_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            source, db = path / 'audit.json', path / 'test.db'
            original = audit('PASS')
            source.write_text(json.dumps(original))
            snapshot_id, created = save_snapshot(source, db)
            self.assertTrue(created)
            self.assertEqual(list_snapshots(db)[0]['id'], snapshot_id)
            self.assertEqual(get_snapshot(snapshot_id, db)[1], original)

    def test_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            source, db = path / 'audit.json', path / 'test.db'
            source.write_text(json.dumps(audit('PASS')))
            first, _ = save_snapshot(source, db)
            self.assertEqual(save_snapshot(source, db), (first, False))
            self.assertEqual(len(list_snapshots(db)), 1)

    def test_improvement(self):
        result = compare_reports(audit('REVIEW'), audit('PASS'))
        self.assertEqual(result['summary']['IMPROVED'], 1)

    def test_worsened(self):
        self.assertEqual(compare_reports(audit('PASS'), audit('FAIL'))['summary']['WORSENED'], 1)

    def test_unknown(self):
        self.assertEqual(compare_reports(audit('UNKNOWN'), audit('PASS'))['summary']['VERIFY'], 1)

    def test_missing(self):
        after = audit('PASS')
        after['checks'] = []
        self.assertEqual(compare_reports(audit('REVIEW'), after)['summary']['MISSING_CHECK'], 1)

    def test_different_targets(self):
        with self.assertRaises(ValueError):
            compare_reports(audit('REVIEW'), audit('PASS', target='other'))

    def test_reversed_time(self):
        with self.assertRaises(ValueError):
            compare_reports(audit('REVIEW', '2026-02-01T00:00:00+00:00'), audit('PASS'))

if __name__ == '__main__':
    unittest.main()

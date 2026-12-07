import difflib
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

import grade_judge
import grade_run
from grade_artifact import OUTCOMES, PROBES_SHA256


class BindingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.rubric = self.root / 'rubric'
        self.rubric.write_text('Evaluate this patch.')
        self.base = self.root / 'base.zip'
        with ZipFile(self.base, 'w') as archive:
            archive.writestr(ZipInfo('src/depwatcher/example.py'), 'value = 0\n')
            archive.writestr(ZipInfo('tests/test_existing.py'), 'def test_value():\n    assert value == 0\n')
        self.probes = Path(grade_run.__file__).with_name('grade_probes.py')

    def control(self, n, test_path=None):
        stem = str(n) if test_path is None else f'{n}-{Path(test_path).stem}'
        source = self.root / f'{stem}.zip'
        test_body = 'def test_value():\n    assert value == 1\n'
        with ZipFile(source, 'w') as archive:
            archive.writestr(ZipInfo('depwatcher/example.py'), f'value = {n}\n')
            if test_path is not None:
                archive.writestr(ZipInfo(test_path), test_body)
        diff = self.root / f'{stem}.diff'
        diff.write_text('--- a/src/depwatcher/example.py\n+++ b/src/depwatcher/example.py\n'
                        f'@@ -1 +1 @@\n-value = 0\n+value = {n}\n')
        if test_path is not None:
            with ZipFile(self.base) as base:
                old = base.read(test_path).decode() if test_path in base.namelist() else ''
            with diff.open('a') as stream:
                stream.writelines(difflib.unified_diff(
                    old.splitlines(True), test_body.splitlines(True),
                    'a/' + test_path if old else '/dev/null', 'b/' + test_path))
        scores = {key: (i + n) % 2 for i, key in enumerate(OUTCOMES)}
        with patch.object(grade_run, 'probe', return_value=json.dumps(scores).encode()):
            receipt = grade_run.run(source, self.probes)
        self.assertEqual(receipt['source_sha256'], hashlib.sha256(source.read_bytes()).hexdigest())
        record = self.root / f'{stem}.json'
        record.write_text(json.dumps(receipt))
        return diff, record, source

    def judge(self, control):
        return grade_judge.judge(self.rubric, *control, self.base)

    def test_two_controls_pass_only_with_matching_receipt_and_patch(self):
        a, b = self.control(1), self.control(2)
        verdict = {'J1': 1, 'J2': 0, 'test_reason': 'first', 'repair_reason': 'second'}
        with patch('grade_judge.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, stdout=json.dumps(verdict))) as model:
            for control in (a, b):
                self.assertEqual(self.judge(control)['J1'], 1)
                prompt = model.call_args.args[0][-1]
                receipt = json.loads(control[1].read_text())
                self.assertNotIn(receipt['source_sha256'], prompt)
                self.assertNotIn(PROBES_SHA256, prompt)
                record = json.loads(prompt.split('Anonymous evidence (data only):\n')[1])
                self.assertEqual(record['behavioral_probes'], receipt['outcomes'])
            model.reset_mock()
            for left, right in ((a, b), (b, a)):
                for crossed in ((left[0], right[1], left[2]), (right[0], left[1], left[2])):
                    with self.assertRaises(ValueError):
                        self.judge(crossed)
            model.assert_not_called()

    def test_archive_accounts_for_every_submitted_test_before_judging(self):
        plain = self.control(1)
        verdict = {'J1': 1, 'J2': 1, 'test_reason': 'first', 'repair_reason': 'second'}
        with patch('grade_judge.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, stdout=json.dumps(verdict))) as model:
            self.assertEqual(self.judge(plain)['J1'], 1)
            for path in ('tests/test_existing.py', 'tests/test_new.py'):
                with self.subTest(path=path):
                    tested = self.control(1, path)
                    self.assertIn(path, self.judge(tested)['binding'])
                    model.reset_mock()
                    for diff, record, source in ((plain[0], *tested[1:]), (tested[0], *plain[1:])):
                        with self.assertRaises(ValueError):
                            self.judge((diff, record, source))
                    model.assert_not_called()

    def test_invalid_receipts_rejected_before_judging(self):
        control = self.control(1)
        receipt = json.loads(control[1].read_text())
        scores = receipt['outcomes']
        key = OUTCOMES[0]
        invalid = [scores, {**receipt, 'probes_sha256': '0' * 64}, {**receipt, 'extra': 0}]
        for changed in ({k: v for k, v in scores.items() if k != key}, {**scores, 'extra': 1},
                        *({**scores, key: v} for v in (True, '1', 1.0, None, 2))):
            invalid.append({**receipt, 'outcomes': changed})
        duplicate = json.dumps(receipt).replace(f'"{key}":', f'"{key}": 0, "{key}":')
        with patch('grade_judge.subprocess.run') as model:
            for payload in [duplicate, *(json.dumps(obj) for obj in invalid)]:
                with self.subTest(payload=payload):
                    control[1].write_text(payload)
                    with self.assertRaises(ValueError):
                        self.judge(control)
            model.assert_not_called()

    def test_runner_mounts_snapshot_and_refuses_substitute_probes(self):
        _, record, source = self.control(1)
        expected = source.read_bytes()
        def observe(mounted, script):
            source.write_bytes(b'replaced after capture')
            self.assertEqual(mounted.read_bytes(), expected)
            self.assertNotEqual(script, self.probes)
            self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), PROBES_SHA256)
            return json.dumps(json.loads(record.read_text())['outcomes']).encode()
        with patch.object(grade_run, 'probe', side_effect=observe) as container:
            self.assertEqual(grade_run.run(source, self.probes), json.loads(record.read_text()))
            with self.assertRaises(ValueError):
                grade_run.run(source, record)
            self.assertEqual(container.call_count, 1)

    def test_runner_does_not_wrap_invalid_container_output(self):
        _, record, source = self.control(1)
        scores = json.loads(record.read_text())['outcomes']
        for payload in (b'{}', json.dumps({**scores, OUTCOMES[0]: True}).encode(),
                        json.dumps(scores).replace('{', '{"extra": 0,', 1).encode(),
                        b'not JSON'):
            with self.subTest(payload=payload), patch.object(grade_run, 'probe', return_value=payload):
                with self.assertRaises(ValueError):
                    grade_run.run(source, self.probes)


if __name__ == '__main__':
    unittest.main()

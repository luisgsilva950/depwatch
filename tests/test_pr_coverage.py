import copy
import runpy
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from coverage import CoverageData

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
GATE = runpy.run_path(str(SCRIPTS / 'coverage-pr-head'))
SHA = 'a' * 40
CONTEXT = SHA + ':10:1'


class ReviewedCoverage(unittest.TestCase):
    def test_receipts_agree_with_merge_gate(self):
        repo = GATE['REPO']
        owner = repo.split('/')[0]
        receipt = dict(
            author={'login': owner},
            state='COMMENTED',
            commit={'oid': SHA},
            body=f'<!-- omp-pr-review:{SHA} -->\n<!-- depwatcher-verdict:PASS -->',
        )
        for name, history, incomplete, accepted in (
            ('signed and reviewed', [receipt], False, True),
            ('another author', [receipt | {'author': {'login': 'another'}}], False, False),
            ('previous head', [receipt | {'commit': {'oid': 'b' * 40}}], False, False),
            ('dismissed and reissued', [receipt | {'state': 'DISMISSED'}, receipt], False, False),
            ('approved and commented', [receipt | {'state': 'APPROVED'}, receipt], False, False),
            (
                'blocked',
                [receipt | {'body': receipt['body'].replace('PASS', 'BLOCKED')}],
                False,
                False,
            ),
            ('truncated', [receipt], True, False),
        ):
            with self.subTest(name=name):
                reviews = dict(
                    nodes=copy.deepcopy(history), pageInfo={'hasPreviousPage': incomplete}
                )
                candidate = dict(
                    state='OPEN',
                    isDraft=False,
                    baseRefName='master',
                    headRefOid=SHA,
                    headRepository={'nameWithOwner': repo},
                    reviewDecision=None,
                    headRefName='test/head',
                    reviews=reviews,
                )

                def api(endpoint, *args, candidate=candidate):
                    if endpoint == 'graphql':
                        return {'data': {'resource': candidate}}
                    return {'sha': SHA, 'commit': {'verification': {'verified': True}}}

                canonical = copy.deepcopy(reviews)
                for row in canonical['nodes']:
                    row['viewerDidAuthor'] = row['author']['login'] == owner
                if accepted:
                    GATE['mission']['check_reviewer'](canonical, SHA)
                    self.assertEqual(GATE['checked_branch']('69', SHA, api), 'test/head')
                else:
                    with self.assertRaises(ValueError):
                        GATE['mission']['check_reviewer'](canonical, SHA)
                    with self.assertRaises(ValueError):
                        GATE['checked_branch']('69', SHA, api)

    def test_independent_source_inventory_preserves_unexecuted_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / 'src/depwatcher'
            package.mkdir(parents=True)
            used, untouched = 'src/depwatcher/used.py', 'src/depwatcher/untouched.py'
            (root / used).write_text('used = True\n')
            (root / untouched).write_text('raise RuntimeError("reporter must not import me")\n')
            for case in ('ok', 'wrong-run', 'missing-module', 'foreign', 'line-only', 'corrupt'):
                with self.subTest(case=case):
                    raw, xml = root / (case + '.data'), root / (case + '.xml')
                    if case == 'corrupt':
                        raw.write_bytes(b'not a database')
                    else:
                        data = CoverageData(basename=raw)
                        try:
                            data.set_context('wrong' if case == 'wrong-run' else CONTEXT)
                            if case == 'line-only':
                                data.add_lines({used: [1]})
                            else:
                                data.add_arcs({used: [(-1, 1), (1, -1)]})
                            if case != 'missing-module':
                                data.touch_file(untouched)
                            if case == 'foreign':
                                data.touch_file('src/unrelated.py')
                            data.write()
                        finally:
                            data.close(force=True)
                    call = subprocess.run(
                        [sys.executable, '-I', SCRIPTS / 'coverage-pr-report', raw, CONTEXT, xml],
                        cwd=root,
                        capture_output=True,
                        text=True,
                    )
                    if case == 'ok':
                        self.assertEqual(call.returncode, 0, call.stderr)
                        counts = {
                            row.get('filename'): row.find('lines/line').get('hits')
                            for row in ET.parse(xml).iter('class')
                        }
                        self.assertEqual(counts, {'used.py': '1', 'untouched.py': '0'})
                    else:
                        self.assertNotEqual(call.returncode, 0)
                        self.assertFalse(xml.exists())

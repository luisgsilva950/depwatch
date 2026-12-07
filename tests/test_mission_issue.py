import json
import os
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

FILE = Path(__file__).resolve().parents[1] / 'scripts' / 'mission-issue'
FILE_CASE = runpy.run_path(str(FILE))['file_case']
REPO = 'https://github.com/luisgsilva950/depwatcher'


class IssueFilingTests(unittest.TestCase):
    def test_reuses_closed_case_on_later_page_even_after_title_changed(self):
        pages = [
            [dict(title='Lost finding', body='', pull_request={}, html_url=f'{REPO}/pull/3')],
            [
                dict(
                    title='Updated title',
                    body='<!-- depwatcher-case:lost-finding -->\n\nEvidence',
                    state='closed',
                    html_url=f'{REPO}/issues/4',
                )
            ],
        ]
        with patch.dict(FILE_CASE.__globals__, gh=lambda *args: json.dumps(pages)):
            result = FILE_CASE('lost-finding', 'Lost finding', 'Updated evidence')
        self.assertEqual(result, f'EXISTING closed {REPO}/issues/4')

    def test_creates_distinct_cases_and_reuses_legacy_title(self):
        saved = [dict(title='Legacy CASE', body='', state='open', html_url=f'{REPO}/issues/7')]

        def github(*args, body=None):
            if args[0] == 'api':
                self.assertIn('--paginate', args)
                self.assertIn('state=all', args[-1])
                return json.dumps([saved])
            self.assertEqual(args[:2], ('issue', 'create'))
            url = f'{REPO}/issues/{len(saved) + 7}'
            saved.append(
                dict(title=args[args.index('--title') + 1], body=body, state='open', html_url=url)
            )
            return url

        with patch.dict(FILE_CASE.__globals__, gh=github):
            legacy = FILE_CASE('old', 'Legacy case', 'More evidence')
            first = FILE_CASE('first', 'First gap', 'Independent evidence')
            second = FILE_CASE('second', 'Second gap', 'Different evidence')
            retry = FILE_CASE('first', 'Retitled first gap', 'Same case')
        self.assertEqual(legacy, f'EXISTING open {REPO}/issues/7')
        self.assertEqual(first, f'CREATED open {REPO}/issues/8')
        self.assertEqual(second, f'CREATED open {REPO}/issues/9')
        self.assertEqual(retry, f'EXISTING open {REPO}/issues/8')

    def test_refuses_to_file_outside_delivery_mode(self):
        result = subprocess.run(
            [sys.executable, str(FILE), 'first', 'Public case'],
            input='Public evidence',
            capture_output=True,
            text=True,
            env={
                **({'SystemRoot': os.environ['SystemRoot']} if os.name == 'nt' else {}),
                'DEPWATCHER_MISSION_MODE': 'local',
            },
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--deliver', result.stderr)

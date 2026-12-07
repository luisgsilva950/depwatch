import contextlib
import io
import json
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

MAIN = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/mission-merge'))['main']
REPO = 'luisgsilva950/depwatcher'
API = f'repos/{REPO}'
URL = f'https://github.com/{REPO}'
HEAD, BASE, MERGED = ('a' * 40, 'b' * 40, 'c' * 40)
ARGS = ['8', '12', HEAD]


class MissionMergeTests(unittest.TestCase):
    def setUp(self):
        self.receipt = dict(
            viewerDidAuthor=True,
            state='COMMENTED',
            commit={'oid': HEAD},
            body=f'No blockers.\n<!-- omp-pr-review:{HEAD} -->\n<!-- depwatcher-verdict:PASS -->',
        )
        self.pr = dict(
            url=f'{URL}/pull/12',
            state='OPEN',
            isDraft=False,
            headRepository={'nameWithOwner': REPO},
            headRefName='mission/issue-8',
            headRefOid=HEAD,
            baseRefName='master',
            baseRefOid=BASE,
            mergeable='MERGEABLE',
            mergeStateStatus='CLEAN',
            reviewDecision=None,
            autoMergeRequest=None,
            isInMergeQueue=False,
            latestOpinionatedReviews={'nodes': [], 'pageInfo': {'hasNextPage': False}},
            reviews={'nodes': [self.receipt], 'pageInfo': {'hasPreviousPage': False}},
            closingIssuesReferences={
                'nodes': [{'url': f'{URL}/issues/8', 'state': 'OPEN'}],
                'totalCount': 1,
            },
        )
        self.run_info = dict(
            head_sha=HEAD,
            head_branch='mission/issue-8',
            head_repository={'full_name': REPO},
            event='pull_request',
            pull_requests=[
                {
                    'url': f'https://api.github.com/{API}/pulls/12',
                    'head': {'sha': HEAD},
                    'base': {'sha': BASE, 'ref': 'master'},
                }
            ],
            status='completed',
            conclusion='success',
            run_attempt=2,
        )
        self.jobs = {
            99: [
                'build',
                'Verify (ubuntu-latest)',
                'Publish GitHub Release',
            ],
            100: ['Conventional commit subjects'],
        }
        self.conclusions = {'Publish GitHub Release': 'skipped'}
        self.merges = []
        self.confirmed = True
        self.changed_head = False
        self.head_at_merge = HEAD
        stub = patch.object(subprocess, 'check_output', side_effect=self.reply)
        self.addCleanup(stub.stop)
        self.gh = stub.start()

    def reply(self, argv):
        self.assertEqual(argv[:4], ['gh', 'api', '--hostname', 'github.com'])
        endpoint, *fields = argv[4:]
        if endpoint == 'graphql' and f'url={URL}/pull/12' in fields:
            result = {'data': {'resource': self.pr}}
        elif endpoint == f'{API}/pulls/12/merge':
            self.merges.append(fields)
            if f'sha={self.head_at_merge}' not in fields:
                raise subprocess.CalledProcessError(1, argv, stderr=b'HTTP 409: head changed')
            result = {'merged': True, 'sha': MERGED}
        elif endpoint == f'{API}/pulls/12':
            result = {
                'merged': self.confirmed,
                'head': {'sha': HEAD},
                'base': {'ref': 'master'},
                'merge_commit_sha': MERGED,
            }
        else:
            for file, run in [('ci.yml', 99), ('commit-subjects.yml', 100)]:
                query = 'event=pull_request&branch=mission%2Fissue-8&per_page=1'
                if endpoint == f'{API}/actions/workflows/{file}/runs?{query}':
                    info = {'id': run, 'path': f'.github/workflows/{file}', **self.run_info}
                    result = {'workflow_runs': [info], 'total_count': 3}
                    break
                if endpoint == f'{API}/actions/runs/{run}/attempts/2/jobs?per_page=100':
                    done = 'completed'
                    jobs = [
                        dict(name=n, conclusion=self.conclusions.get(n, 'success'), status=done)
                        for n in self.jobs[run]
                    ]
                    result = {'jobs': jobs, 'total_count': len(jobs)}
                    if self.changed_head:
                        self.pr['headRefOid'] = 'd' * 40
                    break
            else:
                self.fail(f'Unexpected gh request: {endpoint}')
        return json.dumps(result).encode()

    @staticmethod
    def gate(*args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return MAIN(list(args))

    def test_verification_is_read_only_and_merge_pins_reviewed_head(self):
        self.assertEqual(self.gate(*ARGS), 0)
        self.assertEqual(self.merges, [])
        self.assertEqual(self.gate(*ARGS, '--merge'), 0)
        fields = ['-X', 'PUT', '-f', f'sha={HEAD}', '-f', 'merge_method=squash']
        self.assertEqual(self.merges, [fields])

    def test_agent_review_must_be_unique_clear_and_for_this_head_and_account(self):
        receipt = self.receipt
        for nodes in [
            [],
            [dict(receipt, viewerDidAuthor=False)],
            [dict(receipt, state='DISMISSED')],
            [dict(receipt, commit={'oid': BASE})],
            [dict(receipt, body=receipt['body'].replace(HEAD, BASE))],
            [dict(receipt, body=receipt['body'].replace(':PASS', ':BLOCKED'))],
            [dict(receipt, body='Looks good')],
            [receipt, receipt],
        ]:
            with self.subTest(nodes=nodes), patch.dict(self.pr['reviews'], nodes=nodes):
                self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        with patch.dict(self.pr['reviews']['pageInfo'], hasPreviousPage=True):
            self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(self.merges, [])

    def test_mismatched_or_blocked_pr_never_merges(self):
        other_issue = {'url': f'{URL}-fork/issues/8', 'state': 'OPEN'}
        changes = {'nodes': [{'state': 'CHANGES_REQUESTED'}], 'pageInfo': {'hasNextPage': False}}
        for field, value in [
            ('headRepository', {'nameWithOwner': 'fork/depwatcher'}),
            ('headRefName', 'mission/issue-80'),
            ('baseRefName', 'release'),
            ('headRefOid', BASE),
            ('state', 'CLOSED'),
            ('isDraft', True),
            ('mergeStateStatus', 'BEHIND'),
            ('mergeable', 'UNKNOWN'),
            ('reviewDecision', 'REVIEW_REQUIRED'),
            ('reviewDecision', 'CHANGES_REQUESTED'),
            ('isInMergeQueue', True),
            ('closingIssuesReferences', {'nodes': [other_issue], 'totalCount': 1}),
            (
                'closingIssuesReferences',
                {
                    'nodes': [*self.pr['closingIssuesReferences']['nodes'], other_issue],
                    'totalCount': 2,
                },
            ),
            ('latestOpinionatedReviews', changes),
        ]:
            with self.subTest(field=field, value=value), patch.dict(self.pr, {field: value}):
                self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(self.merges, [])

    def test_wrong_or_stale_workflow_evidence_never_merges(self):
        for field, value in [
            ('event', 'push'),
            ('path', '.github/workflows/imitation.yml'),
            ('pull_requests', []),
            ('head_sha', BASE),
            ('status', 'queued'),
            ('conclusion', 'failure'),
        ]:
            with self.subTest(field=field), patch.dict(self.run_info, {field: value}):
                self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(self.merges, [])

    def test_missing_skipped_and_failed_required_jobs_block_a_green_run(self):
        for name in ('build', 'Verify (ubuntu-latest)', 'Conventional commit subjects'):
            for result in ('skipped', 'failure'):
                with (
                    self.subTest(name=name, result=result),
                    patch.dict(self.conclusions, {name: result}),
                ):
                    self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.jobs[99].remove('build')
        self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(self.merges, [])

    def test_head_changed_during_checks(self):
        self.changed_head = True
        self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(self.merges, [])

    def test_merge_must_be_confirmed(self):
        self.confirmed = False
        self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(len(self.merges), 1)

    def test_server_rejects_racing_push_without_retry(self):
        self.head_at_merge = 'd' * 40
        self.assertNotEqual(self.gate(*ARGS, '--merge'), 0)
        self.assertEqual(len(self.merges), 1)
        self.assertIn(f'sha={HEAD}', self.merges[0])

    def test_invalid_identifiers_and_abbreviated_mutation_flag(self):
        invalid = [('0', '12', HEAD), ('8', '-1', HEAD), ('8', '12', HEAD[:7]), (*ARGS, '--mer')]
        for args in invalid:
            with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                self.gate(*args)
            self.assertNotEqual(error.exception.code, 0)
        self.gh.assert_not_called()

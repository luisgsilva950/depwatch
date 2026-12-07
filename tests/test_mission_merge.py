import contextlib
import io
import json
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

MAIN = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/mission-merge'))['main']
SHIP = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/ship-merge'))['main']
REPO = 'luisgsilva950/depwatcher'
API = f'repos/{REPO}'
URL = f'https://github.com/{REPO}'
HEAD, BASE, MERGED = ('a' * 40, 'b' * 40, 'c' * 40)
ARGS = ['8', '12', HEAD]


class MergeFixture(unittest.TestCase):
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
            result = {'data': {'resource': self.pr, 'viewer': {'login': REPO.split('/')[0]}}}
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
                branch = self.pr['headRefName'].replace('/', '%2F')
                query = f'event=pull_request&branch={branch}&per_page=1'
                if endpoint == f'{API}/actions/workflows/{file}/runs?{query}':
                    info = {
                        'id': run,
                        'check_suite_id': run,
                        'path': f'.github/workflows/{file}',
                        **self.run_info,
                    }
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


class MissionMergeTests(MergeFixture):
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


class ShipMergeTests(MergeFixture):
    def setUp(self):
        super().setUp()
        self.pr.update(
            repository={
                'owner': {'login': REPO.split('/')[0]},
                'defaultBranchRef': {'name': 'main', 'target': {'oid': BASE}},
            },
            baseRefName='main',
            title='fix(adapter): normalize package names',
            headRefName='fix/adapter',
            closingIssuesReferences={'totalCount': 0, 'nodes': []},
        )
        self.run_info['head_branch'] = 'fix/adapter'
        self.run_info['pull_requests'][0]['base']['ref'] = 'main'
        self.verified = True
        self.move_default = False
        self.files = [{'filename': 'src/depwatcher/adapter.py'}]
        self.details = [{'id': 27, 'creator': {'id': 22429695}}]
        self.statuses = [
            {
                'id': 27,
                'context': 'codecov/patch',
                'state': 'success',
                'target_url': 'https://app.codecov.io/gh',
            }
        ]
        self.check = dict(
            head_sha=HEAD,
            app={'slug': 'github-actions'},
            name='Publish GitHub Release',
            check_suite={'id': 99},
            status='completed',
            conclusion='skipped',
        )

    def reply(self, argv):
        route = f'{API}/commits/{HEAD}'
        endpoint = argv[4]
        if endpoint == route:
            result = {'sha': HEAD, 'commit': {'verification': {'verified': self.verified}}}
        elif endpoint == f'{route}/check-runs?filter=latest&per_page=100':
            result = {'total_count': 1, 'check_runs': [self.check]}
        elif endpoint == f'{route}/status?per_page=100':
            if self.move_default:
                self.pr['repository']['defaultBranchRef']['target']['oid'] = MERGED
            result = {'sha': HEAD, 'total_count': len(self.statuses), 'statuses': self.statuses}
        elif endpoint.startswith(f'{route}/statuses?per_page=100&page='):
            start = 100 * (int(endpoint.split('=')[-1]) - 1)
            result = self.details[start : start + 100]
        elif endpoint.startswith(f'{API}/pulls/12/files?per_page=100&page='):
            start = 100 * (int(endpoint.split('=')[-1]) - 1)
            result = self.files[start : start + 100]
        else:
            return super().reply(argv)
        self.assertEqual(len(argv), 5)  # All REST calls above must be reads.
        return json.dumps(result).encode()

    @staticmethod
    def gate(*extra):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return SHIP(['12', 'fix/adapter', BASE, HEAD, *extra])

    def test_signed_green_ordinary_pr_is_read_only(self):
        self.assertEqual(self.gate(), 0)
        with self.assertRaises(SystemExit):
            self.gate('--merge')
        self.assertEqual(self.merges, [])

    def test_unsigned_and_stale_evidence(self):
        self.verified = False
        self.assertNotEqual(self.gate(), 0)
        self.verified = True
        self.changed_head = True
        self.assertNotEqual(self.gate(), 0)

    def test_other_skipped_check_even_with_release_name_blocks(self):
        self.check['check_suite']['id'] = 101
        self.assertNotEqual(self.gate(), 0)

    def test_patch_applicability_uses_both_paths_and_coverage_scope(self):
        self.statuses.clear()
        for patch_state in ('missing', 'neutral', 'skipped'):
            if patch_state != 'missing':
                self.check.update(
                    app={'slug': 'codecov'}, name='codecov/patch', conclusion=patch_state
                )
            for old, new, allowed in (
                ('docs/guide.md', 'tests/test_adapter.py', True),
                ('scripts/check', 'src/depwatcher/template.html', True),
                ('src/depwatcher/adapter.py', 'docs/guide.md', False),
                ('tests/test_adapter.py', 'src/depwatcher/sub/adapter.py', False),
                ('pyproject.toml', 'docs/settings.md', False),
                ('docs/settings.md', '.github/codecov.yml', False),
            ):
                with self.subTest(patch_state=patch_state, old=old, new=new):
                    self.files = [{'filename': new, 'previous_filename': old}]
                    self.assertEqual(self.gate() == 0, allowed)

    def test_patch_status_authenticates_current_status_id_on_reviewed_sha(self):
        self.details.insert(0, {'id': 26, 'creator': {'id': 22429695}})
        for creator in ({'id': 999, 'login': 'codecov[bot]'}, None, {}):
            with self.subTest(creator=creator):
                self.details[1]['creator'] = creator
                self.assertNotEqual(self.gate(), 0)
        self.details.pop()
        self.assertNotEqual(self.gate(), 0)

    def test_evidence_on_second_page(self):
        self.details[:0] = [{'id': 99, 'creator': None}] * 100
        self.assertEqual(self.gate(), 0)
        self.statuses.clear()
        self.files[:0] = [{'filename': f'docs/{i}.md'} for i in range(100)]
        self.assertNotEqual(self.gate(), 0)
        self.files.pop()
        self.assertEqual(self.gate(), 0)

    def test_unmeasured_diff_does_not_excuse_failed_checks(self):
        self.files = [{'filename': 'tests/test_adapter.py'}]
        self.statuses.clear()
        self.check.update(app={'slug': 'codecov'}, name='codecov/patch', conclusion='failure')
        self.assertNotEqual(self.gate(), 0)

    def test_failed_external_status_blocks_green_workflows(self):
        self.statuses.append({'context': 'policy', 'state': 'failure'})
        self.assertNotEqual(self.gate(), 0)

    def test_upstream_moves_without_changing_pr_or_ci_base(self):
        self.move_default = True
        self.assertNotEqual(self.gate(), 0)

    def test_nonconforming_squash_subject_blocks(self):
        self.pr['title'] = 'Update packages'
        self.assertNotEqual(self.gate(), 0)

    def test_project_only_coverage_does_not_verify_measured_patch(self):
        self.statuses[0]['context'] = 'codecov/project'
        self.assertNotEqual(self.gate(), 0)
        self.check.update(app={'slug': 'codecov'}, name='codecov/patch', conclusion='success')
        self.assertEqual(self.gate(), 0)

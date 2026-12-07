import copy
import runpy
import unittest
from pathlib import Path


class PublicationEvidence(unittest.TestCase):
    def test_only_the_validation_jobs_exact_attempt_artifact_can_be_published(self):
        gate = runpy.run_path(
            str(Path(__file__).resolve().parents[1] / 'scripts/coverage-pr-artifact')
        )
        repo, master, sha = gate['REPO'], 'a' * 40, 'b' * 40
        run = dict(
            id=85,
            workflow_id=90,
            event='workflow_dispatch',
            conclusion='success',
            head_branch='master',
            head_sha=master,
            head_repository={'full_name': repo},
            path='.github/workflows/reviewed-pr-coverage.yml',
            display_title=f'Reviewed coverage PR 69 at {sha}',
            run_attempt=2,
        )
        receipt = dict(name='Validated XML artifact 42', conclusion='success')
        jobs = dict(
            total_count=3,
            jobs=[
                dict(name=n, conclusion='success', steps=[receipt] if n == 'validate' else [])
                for n in ('authorize', 'measure', 'validate')
            ],
        )
        artifact = dict(id=42, expired=False, workflow_run={'id': 85}, name=f'validated-2-{sha}')
        route = f'repos/{repo}/actions'
        base = {
            f'{route}/workflows/reviewed-pr-coverage.yml': {'id': 90},
            f'{route}/runs/85/attempts/2/jobs?per_page=100': jobs,
            f'{route}/artifacts/42': artifact,
        }
        resolve = gate['resolve']
        self.assertEqual(resolve(run, master, base.__getitem__), ('69', sha, '42'))
        for key, invalid in [
            ('event', 'pull_request'),
            ('head_branch', 'feature'),
            ('head_repository', {'full_name': 'fork/depwatcher'}),
            ('head_sha', 'c' * 40),
            ('workflow_id', 91),
            ('conclusion', 'failure'),
            ('display_title', 'missing SHA'),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                resolve(run | {key: invalid}, master, base.__getitem__)
        for key, invalid in [
            ('id', 43),
            ('expired', True),
            ('workflow_run', {'id': 86}),
            ('name', f'validated-1-{sha}'),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                resolve(
                    run,
                    master,
                    (base | {f'{route}/artifacts/42': artifact | {key: invalid}}).__getitem__,
                )
        for case in ('duplicate', 'failed', 'wrong job', 'another artifact', 'missing job'):
            with self.subTest(case=case), self.assertRaises(ValueError):
                changed = copy.deepcopy(jobs)
                validator = changed['jobs'][-1]
                if case == 'duplicate':
                    validator['steps'].append(receipt)
                elif case == 'failed':
                    validator['conclusion'] = 'failure'
                elif case == 'wrong job':
                    changed['jobs'][1]['steps'] = validator.pop('steps')
                    validator['steps'] = []
                elif case == 'another artifact':
                    validator['steps'][0]['name'] = 'Raw artifact 42'
                else:
                    changed['jobs'].pop(0)
                resolve(
                    run,
                    master,
                    (base | {f'{route}/runs/85/attempts/2/jobs?per_page=100': changed}).__getitem__,
                )

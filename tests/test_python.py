import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from packaging.markers import default_environment
from packaging.requirements import Requirement

from depwatcher.adapters import python


def item(name, version='1', deps=(), extras=()):
    wheel = f'{name.replace("-", "_")}-{version}-py3-none-any.whl'
    return {
        'metadata': {
            'name': name,
            'version': version,
            'requires_dist': list(deps),
            'provides_extra': list(extras),
        },
        'is_direct': False,
        'download_info': {'url': f'https://files.pythonhosted.org/packages/{wheel}'},
    }


def report(*items):
    return {'version': '1', 'install': list(items), 'environment': default_environment()}


def coordinates(graph):
    return {(n.coord.name, n.coord.version) for n in graph.nodes.values() if n.coord}


class PythonAdapterTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def file(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return path

    def test_nested_inclusions_constraints_and_active_fallback(self):
        root = self.file('requirements.txt', '-r sub/base.txt\n-r sub/base.txt\n-c limits.txt\n')
        self.file(
            'sub/base.txt',
            'Demo_Lib[docs]>=2,<4\nknown==1.3\ninactive==4 ; python_version < "1"\nwild==2.*\n',
        )
        self.file('limits.txt', '-c sub/pins.txt\n-r sub/direct.txt\n')
        self.file('sub/pins.txt', 'demo-lib==3.1\nnot-installed==9\n')
        self.file('sub/direct.txt', 'nested==2\n')
        with patch.object(python, 'resolve', side_effect=RuntimeError('offline')) as resolver:
            graph = python.analyze(root, 'project')
        direct, limits, _, _ = resolver.call_args.args
        self.assertCountEqual(
            direct, ['demo-lib[docs]<4,>=2', 'known==1.3', 'wild==2.*', 'nested==2']
        )
        self.assertCountEqual(limits, ['demo-lib==3.1', 'not-installed==9'])
        self.assertEqual(
            coordinates(graph), {('known', '1.3'), ('demo-lib', '3.1'), ('nested', '2')}
        )
        self.assertTrue(graph.errors)
        self.assertTrue(
            any(
                Path(s['file']) == self.root / 'sub' / 'base.txt'
                and s['line'] == 3
                and not s['incomplete']
                and s['package'] == 'inactive'
                for s in graph.skipped
            )
        )
        self.assertEqual(graph.environment['sys_platform'], sys.platform)

    def test_roots_include_indirect_consumers_shared_files_and_cycles(self):
        a = self.file('requirements-a.txt', '-r intermediate.in\n')
        self.file('intermediate.in', '-r requirements-b.txt\n-c requirements-common.txt\n')
        b = self.file('requirements-b.txt', '-r requirements-a.txt\n')
        common = self.file('requirements-common.txt', 'shared==1\n')
        other = self.file('other/requirements.txt', '-c ../requirements-common.txt\n')
        selected = python.roots([common, other, b, a, a])
        self.assertIn(other, selected)
        self.assertNotIn(common, selected)
        self.assertEqual(len(set(selected) & {a, b}), 1)
        self.assertEqual(len(selected), 2)
        graph = python.analyze(a, 'project')
        self.assertTrue(
            any(
                s['file'] == str(b) and s['line'] == 1 and 'include cycle' in s['reason']
                for s in graph.skipped
            )
        )

    def test_private_index_included_late_blocks_even_earlier_pins(self):
        root = self.file('requirements.txt', 'company-api==1.0\n--requirement=child.txt\n')
        child = self.file(
            'child.txt',
            '# metadata\n--extra-index-url https://user:secret@private.invalid/simple\n',
        )
        with patch.object(python, 'resolve') as resolver:
            graph = python.analyze(root, 'project')
        resolver.assert_not_called()
        self.assertEqual(coordinates(graph), set())
        self.assertTrue(any(s['file'] == str(child) and s['line'] == 2 for s in graph.skipped))
        self.assertTrue(any(s['package'] == 'company-api' for s in graph.skipped))
        self.assertNotIn('secret', repr(graph.skipped))

    def test_missing_and_remote_includes_have_location_and_unknown_origin(self):
        for include in ['missing.txt', 'https://user:secret@private.invalid/requirements.txt']:
            with self.subTest(include=include):
                root = self.file('requirements.txt', f'private-by-default==1\n-r {include}\n')
                with patch.object(python, 'resolve') as resolver:
                    graph = python.analyze(root, 'test')
                resolver.assert_not_called()
                self.assertFalse(coordinates(graph))
                self.assertTrue(
                    any(s['file'] == str(root) and s['line'] == 2 for s in graph.skipped)
                )
                self.assertNotIn('secret', repr(graph.skipped))

    def test_unreadable_include_preserves_consuming_root_without_guessing_pins(self):
        root = self.file('requirements.txt', '-r "unfinished\n-r requirements-child.txt\nknown==1')
        child = self.file('requirements-child.txt', 'partial==1\\')
        self.assertEqual(python.roots([child, root]), [root])
        with patch.object(python, 'resolve') as resolver:
            graph = python.analyze(root, 'test')
        resolver.assert_not_called()
        self.assertFalse(coordinates(graph))
        self.assertEqual(
            {(s['file'], s['line']) for s in graph.skipped},
            {(str(root), 1), (str(root), 2), (str(root), 3)},
        )

    def test_local_archive_and_editable_names_block_only_the_corresponding_pins(self):
        root = self.file(
            'workspace/requirements.txt',
            '-e .\n-e git+https://example.invalid/repo#egg=editable\n'
            './dist/archive-1.tar.gz\n-e https://example.invalid/project\n'
            'workspace==1\neditable==2\narchive==3\nknown===4\n',
        )
        with patch.object(python, 'resolve', return_value=report(item('known', '4'))) as resolver:
            graph = python.analyze(root, 'test')
        self.assertEqual(resolver.call_args.args[0], ['known===4'])
        self.assertEqual(coordinates(graph), {('known', '4')})
        self.assertEqual({s['line'] for s in graph.skipped if s['incomplete']}, set(range(1, 8)))

    def test_unsupported_options_versions_and_markers_do_not_hide_public_sibling(self):
        root = self.file(
            'requirements.txt',
            '--prefer-binary\nbad-hash==1 --hash=sha256:ab\nlocal==1+dev\n'
            'unknown===unversioned\nconditional; os_name ~= "not-a-version"\n'
            'archive.zip; python_version >= "3"\nknown==2\n',
        )
        with patch.object(python, 'resolve', return_value=report(item('known', '2'))) as resolver:
            graph = python.analyze(root, 'test')
        self.assertEqual(resolver.call_args.args[0], ['known==2'])
        self.assertEqual(coordinates(graph), {('known', '2')})
        self.assertEqual({s['line'] for s in graph.skipped if s['incomplete']}, set(range(1, 7)))

    def test_direct_vcs_local_and_editable_aliases_do_not_become_public(self):
        root = self.file(
            'requirements.txt',
            'known==1\ncompany_api==1\ninternal==2\ncorp==3\n'
            'internal @ git+https://example.invalid/repo\n'
            '-e company-api @ https://private.invalid/company.whl\n'
            './corp-3-py3-none-any.whl\n./vendor/project\n',
        )
        with patch.object(python, 'resolve', side_effect=RuntimeError('offline')) as resolver:
            graph = python.analyze(root, 'test')
        self.assertEqual(resolver.call_args.args[0], ['known==1'])
        self.assertEqual(coordinates(graph), {('known', '1')})
        self.assertEqual({s['line'] for s in graph.skipped}, set(range(1, 9)))

    def test_bare_name_matching_local_project_is_not_a_public_pin_or_dependency(self):
        root = self.file('requirements.txt', 'known==1\n-r sub/deps.in\ninternal==4\n')
        included = self.file('sub/deps.in', 'internal\nprivate-lib[fast]\n')
        self.file('internal/pyproject.toml', '[project]\nname="internal"\nversion="4"\n')
        self.file('sub/private-lib/setup.py', "raise AssertionError('must never execute')\n")
        with patch.object(python, 'resolve', return_value=report(item('known'))) as resolver:
            graph = python.analyze(root, 'test')
        self.assertEqual(resolver.call_args.args[0], ['known==1'])
        self.assertEqual(resolver.call_args.kwargs['excluded'], {'internal', 'private-lib'})
        self.assertEqual(coordinates(graph), {('known', '1')})
        self.assertEqual({s['line'] for s in graph.skipped if s['file'] == str(included)}, {1, 2})

    def test_only_validated_lines_and_hashes_reach_isolated_pip(self):
        digest = 'ab' * 32
        root = self.file(
            'requirements.txt',
            '--index-url https://pypi.org/simple/\n--require-hashes\n'
            '-r "included file.in"\n-c versions.txt\n',
        )
        self.file(
            'included file.in',
            f'thing==1 ; python_version >= "3" \\\n    --hash=sha256:{digest}  # repeatable\n',
        )
        self.file('versions.txt', f'thing<=1 --hash sha256:{digest}\n')

        def simulate(args, *, cwd, env, **kwargs):
            self.assertFalse(cwd.is_relative_to(self.root))
            self.assertEqual(env['PIP_CONFIG_FILE'], os.devnull)
            for key in ('PYTHONPATH', 'PIP_EXTRA_INDEX_URL', 'HTTPS_PROXY', 'NETRC'):
                self.assertNotIn(key, env)
            for flag in (
                '-I',
                '--isolated',
                '--dry-run',
                '--ignore-installed',
                '--only-binary=:all:',
                '--no-cache-dir',
                '--require-hashes',
            ):
                self.assertIn(flag, args)
            args = args[args.index('install') :]
            self.assertEqual(args[args.index('--index-url') + 1], 'https://pypi.org/simple')
            self.assertEqual(
                (cwd / args[args.index('-r') + 1]).read_text().strip(),
                f'thing==1 --hash=sha256:{digest}',
            )
            self.assertEqual(
                (cwd / args[args.index('-c') + 1]).read_text().strip(),
                f'thing<=1 --hash=sha256:{digest}',
            )
            (cwd / args[args.index('--report') + 1]).write_text(json.dumps(report(item('thing'))))
            return subprocess.CompletedProcess(args, 0)

        poisoned = dict(
            PYTHONPATH=str(self.root),
            PIP_EXTRA_INDEX_URL='https://private.invalid',
            HTTPS_PROXY='http://private.invalid',
            NETRC=str(self.root / 'auth'),
        )
        with (
            patch.dict(os.environ, poisoned),
            patch.object(python.subprocess, 'run', side_effect=simulate),
        ):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('thing', '1')})
        self.assertFalse(graph.errors or graph.skipped)

    def test_exact_pin_missing_from_candidate_set(self):
        path = self.file('requirements.txt', 'demo-client==1.2.0\n')
        run = subprocess.run

        def empty_index(args, **kwargs):
            # Exercise the installed pip and its real diagnostic, without network.
            return run([*args, '--no-index'], **kwargs)

        with patch.object(python.subprocess, 'run', side_effect=empty_index):
            graph = python.analyze(path, 'test')
        self.assertFalse(graph.errors or graph.skipped)
        self.assertEqual(
            graph.unavailable[0]['reason'],
            '⚠️  No matching version found for demo-client==1.2.0 among compatible public PyPI wheels.',
        )
        self.assertEqual(coordinates(graph), {('demo-client', '1.2.0')})

    def test_missing_direct_and_transitive_do_not_hide_other_paths(self):
        path = self.file('requirements.txt', 'missing==3\nparent==1\n-c constraints.txt\n')
        self.file('constraints.txt', 'leaf==7\n')
        answers = [
            python._VersionNotFound(Requirement('missing==3')),
            python._VersionNotFound(Requirement('leaf>=6')),
            report(item('parent', deps=['leaf>=6', 'healthy']), item('healthy')),
        ]
        with patch.object(python, 'resolve', side_effect=answers) as resolver:
            graph = python.analyze(path, 'test')
        self.assertEqual(resolver.call_args.args[0], ['parent==1'])
        self.assertEqual(resolver.call_args.args[1], ['leaf==7'])
        self.assertEqual(set(resolver.call_args.kwargs['unavailable']), {'missing==3', 'leaf>=6'})
        self.assertFalse(graph.errors or graph.skipped)
        self.assertEqual({u['package'] for u in graph.unavailable}, {'leaf', 'missing'})
        self.assertEqual(graph.edges['parent==1'], {'leaf==7', 'healthy==1'})
        self.assertEqual(
            coordinates(graph), {('missing', '3'), ('parent', '1'), ('leaf', '7'), ('healthy', '1')}
        )

    def test_inconclusive_pip_diagnostics_do_not_establish_a_missing_version(self):
        path = self.file('requirements.txt', 'demo-client==1.2.0\n')
        for diagnostic in (
            b'WARNING: Retrying https://user:secret@private.invalid/simple\nERROR: No matching distribution found for demo-client==1.2.0\n',
            b'ERROR: ResolutionImpossible\n',
            b'ERROR: No matching distribution found for demo-client==',  # Truncated stderr.
        ):

            def reject(args, *, stderr, diagnostic=diagnostic, **kwargs):
                stderr.write(diagnostic)
                return subprocess.CompletedProcess(args, 1)

            with (
                self.subTest(diagnostic=diagnostic),
                patch.object(python.subprocess, 'run', side_effect=reject),
            ):
                graph = python.analyze(path, 'test')
            self.assertTrue(graph.errors[0].startswith('❌  pip resolution failed'))
            self.assertNotIn('secret', graph.errors[0])
            self.assertEqual(graph.unavailable, [])
            self.assertEqual(coordinates(graph), {('demo-client', '1.2.0')})

    def test_transport_failure_after_missing_pin_keeps_both_distinct_outcomes(self):
        root = self.file(
            'requirements.txt',
            'missing==1\nknown==2\nlocal @ file:../vendor/local.whl\n',
        )

        def resolve_batch(args, *, cwd, stderr, **kwargs):
            self.assertEqual((cwd / 'excluded.txt').read_text().splitlines(), ['local'])
            if 'missing==1' in (cwd / 'req.txt').read_text().splitlines():
                stderr.write(b'ERROR: No matching distribution found for missing==1\n')
            else:
                self.assertEqual((cwd / 'unavailable.txt').read_text().splitlines(), ['missing==1'])
                (cwd / 'transport-error').touch()
            return subprocess.CompletedProcess(args, 1)

        with patch.object(python.subprocess, 'run', side_effect=resolve_batch):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('missing', '1'), ('known', '2')})
        self.assertEqual([(u['package'], u['line']) for u in graph.unavailable], [('missing', 1)])
        self.assertTrue(any('Could not access the public index' in e for e in graph.errors))
        self.assertEqual({s['package'] for s in graph.skipped}, {'known', 'local'})

    def test_repeated_missing_transitive_is_incomplete_not_a_retry_loop(self):
        root = self.file('requirements.txt', 'parent==1')
        missing = python._VersionNotFound(Requirement('leaf==1'))
        with patch.object(python, 'resolve', side_effect=[missing, missing]):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('parent', '1')})
        self.assertTrue(any('remaining dependency graph' in e for e in graph.errors))
        self.assertEqual([s['package'] for s in graph.skipped], ['parent'])

    def test_resolver_requires_work_area_outside_scanned_project(self):
        root = self.file('repo/requirements.txt', 'known==1\n')
        tempdir = root.parent / 'tmp'
        tempdir.mkdir()
        outside = self.root / 'home'
        outside.mkdir()

        def isolated(args, *, cwd, **kwargs):
            self.assertEqual(cwd.parent, outside)
            (cwd / 'report.json').write_text(json.dumps(report(item('known'))))
            return subprocess.CompletedProcess(args, 0)

        with (
            patch.object(tempfile, 'gettempdir', return_value=str(tempdir)),
            patch.object(python.subprocess, 'run', side_effect=isolated) as runner,
        ):
            with patch.object(Path, 'home', return_value=outside):
                healthy = python.analyze(root, 'test')
            with patch.object(Path, 'home', return_value=root.parent):
                incomplete = python.analyze(root, 'test')
        runner.assert_called_once()
        self.assertEqual(coordinates(healthy), {('known', '1')})
        self.assertFalse(healthy.errors or healthy.skipped)
        self.assertEqual(coordinates(incomplete), {('known', '1')})
        self.assertTrue(any('outside the project' in e for e in incomplete.errors))
        self.assertEqual([s['package'] for s in incomplete.skipped], ['known'])

    def test_failed_resolver_or_invalid_output_preserves_only_direct_pins(self):
        root = self.file('requirements.txt', 'pinned==1\nfloating\n')
        for mode, reason in (
            ('timeout', 'timed out'),
            ('missing', 'read its report'),
            ('array', 'Invalid pip report'),
        ):

            def incomplete(args, *, cwd, timeout, mode=mode, **kwargs):
                if mode == 'timeout':
                    raise subprocess.TimeoutExpired(args, timeout)
                if mode == 'array':
                    (cwd / 'report.json').write_text('[]')
                return subprocess.CompletedProcess(args, 0)

            with (
                self.subTest(mode=mode),
                patch.object(python.subprocess, 'run', side_effect=incomplete),
            ):
                graph = python.analyze(root, 'test')
                self.assertEqual(coordinates(graph), {('pinned', '1')})
                self.assertTrue(any(reason in e for e in graph.errors), graph.errors)
                self.assertEqual({s['package'] for s in graph.skipped}, {'pinned', 'floating'})

    def test_invalid_resolver_metadata_never_advertises_resolved_dependencies(self):
        root = self.file('requirements.txt', 'pinned==1\nfloating\n')
        valid = item('floating')
        for data in (
            report(valid) | {'version': 'unknown'},
            report(valid) | {'environment': None},
            report(valid, valid),
            report(valid | {'metadata': valid['metadata'] | {'name': 'not a package'}}),
            report(valid | {'metadata': valid['metadata'] | {'requires_dist': {}}}),
        ):
            with self.subTest(data=data), patch.object(python, 'resolve', return_value=data):
                graph = python.analyze(root, 'test')
                self.assertEqual(coordinates(graph), {('pinned', '1')})
                self.assertTrue(graph.errors)
                self.assertEqual({s['package'] for s in graph.skipped}, {'pinned', 'floating'})

    def test_unusable_metadata_edges_do_not_hide_verified_sibling_or_invent_versions(self):
        root = self.file('requirements.txt', 'parent\n')
        parent = item(
            'parent',
            deps=[
                '!',
                'conditional; os_name ~= "not-a-version"',
                'unknown===unversioned',
                'contradiction==1,!=1',
                'verified',
            ],
        )
        with patch.object(python, 'resolve', return_value=report(parent, item('verified'))):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('parent', '1'), ('verified', '1')})
        self.assertEqual(graph.edges['parent==1'], {'verified==1'})
        self.assertCountEqual(
            [s['package'] for s in graph.skipped],
            ['parent', 'parent', 'unknown', 'contradiction'],
        )

    def test_constraint_extras_do_not_establish_a_pin(self):
        root = self.file('requirements.txt', 'known==1\nfloating\n-c limits.txt\n')
        constraint = self.file('limits.txt', 'floating[extra]==2\n')
        with patch.object(python, 'resolve') as resolver:
            graph = python.analyze(root, 'test')
        resolver.assert_not_called()
        self.assertEqual(coordinates(graph), {('known', '1')})
        self.assertTrue(graph.errors)
        self.assertIn(
            (str(constraint), 1, 'floating'),
            [(s['file'], s['line'], s['package']) for s in graph.skipped],
        )

    def test_guard_failure_preserves_other_pins_not_the_ambiguous_name(self):
        root = self.file('requirements.txt', 'public==2\nambiguous==1\n')

        def rejected(args, *, cwd, **kwargs):
            (cwd / 'denied.txt').write_text('ambiguous\n', encoding='ascii')
            return subprocess.CompletedProcess(args, 1)

        with patch.object(python.subprocess, 'run', side_effect=rejected):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('public', '2')})
        self.assertTrue(graph.errors)
        self.assertTrue(any(s['package'] == 'ambiguous' for s in graph.skipped))

    def test_extras_are_attributed_to_the_requesting_path_only(self):
        root = self.file('requirements.txt', 'left\nright\n')
        data = report(
            item('left', deps=['shared']),
            item('right', deps=['shared[UI]']),
            item(
                'shared',
                extras=['ui'],
                deps=['base', 'optional[fast]; extra == "ui"', 'off ; python_version < "1"'],
            ),
            item('optional', extras=['fast'], deps=['leaf ; extra == "fast"']),
            item('leaf', deps=['right']),
            item('base'),
        )
        with patch.object(python, 'resolve', return_value=data):
            graph = python.analyze(root, 'test')

        def reachable(start):
            todo, seen = [start], set()
            while todo:
                key = todo.pop()
                if key not in seen:
                    seen.add(key)
                    todo.extend(graph.edges.get(key, ()))
            return {graph.nodes[k].coord.name for k in seen}

        roots = {graph.nodes[k].coord.name: k for k in graph.edges['']}
        self.assertNotIn('leaf', reachable(roots['left']))
        self.assertIn('leaf', reachable(roots['right']))
        self.assertNotIn(('off', '1'), coordinates(graph))
        self.assertFalse(graph.errors or graph.skipped)

    def test_metadata_provenance_and_active_direct_edges_override_apparent_public_pins(self):
        root = self.file('requirements.txt', 'root==1\nsecret==1\nother==1\n')
        private = item('other')
        private['download_info']['url'] = 'https://private.invalid/other.whl'
        data = report(
            private,
            item('secret', deps=['child']),
            item('child'),
            item(
                'root',
                deps=[
                    'secret @ https://private.invalid/secret.whl',
                    'public',
                    'public @ https://private.invalid/elsewhere.whl ; python_version < "1"',
                ],
            ),
        )
        data['install'].append(item('public'))
        with patch.object(python, 'resolve', return_value=data):
            graph = python.analyze(root, 'test')
        self.assertEqual(coordinates(graph), {('root', '1'), ('public', '1')})
        self.assertTrue({'secret', 'other'} <= {s['package'] for s in graph.skipped})

    def test_guard_rejects_even_direct_extra_dependencies_before_preparation(self):
        # Exercise real pip constructors offline, including the case where a parent
        # has no link yet (so pip's own PyPI direct-dependency check cannot help).
        probe = """
from pip._internal.req.constructors import install_req_from_req_string
from pip._internal.models.link import Link
parent = install_req_from_req_string('demo[extra]')
for spec in ['child @ file:///nonexistent/project',
             'child @ https://files.pythonhosted.org/packages/child-1-py3-none-any.whl']:
    try:
        install_req_from_req_string(spec, comes_from=parent)
    except InstallationError:
        continue
    raise AssertionError('direct dependency accepted')
for url in ['https://files.pythonhosted.org/packages/child.tar.gz',
            'https://private.invalid/packages/child-1-py3-none-any.whl']:
    try:
        parent.link = Link(url)
    except InstallationError:
        continue
    raise AssertionError('unsafe candidate accepted')
parent.link = Link('https://files.pythonhosted.org/packages/demo-1-py3-none-any.whl')
"""
        result = subprocess.run(
            [sys.executable, '-I', '-c', python._PIP_GUARD + probe],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_real_pip_can_produce_a_report_without_network_or_installation(self):
        run = subprocess.run

        def offline(args, **kwargs):
            script = args.index('-c') + 1
            guard = (
                'import sys\ndef offline(event,args):\n'
                "    if event in ('socket.getaddrinfo', 'socket.connect'): raise RuntimeError('network forbidden')\n"
                'sys.addaudithook(offline)\n'
            )
            args[script] = guard + args[script]
            return run(args, **kwargs)

        with patch.object(python.subprocess, 'run', side_effect=offline):
            data = python.resolve(['ignored==1 ; python_version < "0"'], [], self.root)
        self.assertEqual(data['install'], [])
        self.assertEqual(data['environment']['sys_platform'], sys.platform)

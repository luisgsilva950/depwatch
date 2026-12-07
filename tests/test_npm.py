import json
import tempfile
import unittest
from pathlib import Path

from depwatcher.adapters import npm
from depwatcher.model import Coord


def package(name, version='1.2.3', **fields):
    return {
        'version': version,
        'resolved': f'https://registry.npmjs.org/{name}/-/{name.split("/")[-1]}-{version}.tgz',
        **fields,
    }


class NpmLockTest(unittest.TestCase):
    def scan(self, entries, version=3):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'package-lock.json')
            path.write_text(
                json.dumps({'lockfileVersion': version, 'packages': entries}), encoding='utf-8'
            )
            return npm.analyze(path, 'app')

    def test_nested_hoisted_dev_optional_and_peer(self):
        a = 'node_modules/a'
        entries = {
            '': {'devDependencies': {'a': '^1'}, 'optionalDependencies': {'absent': '*'}},
            a: package('a', dependencies={'@s/b': '*', 'c': '*'}, devDependencies={'ignored': '*'}),
            a + '/node_modules/@s/b': package(
                '@s/b',
                peerDependencies={'c': '*', 'optional-peer': '*'},
                peerDependenciesMeta={'optional-peer': {'optional': True}},
            ),
            a + '/node_modules/c': package('c'),
            'node_modules/@s/b': package('@s/b', '2.0.0'),
        }
        for version in (2, 3):
            with self.subTest(version=version):
                g = self.scan(entries, version)
                self.assertEqual(g.edges[''], {a})
                self.assertEqual(g.edges[a], {a + '/node_modules/@s/b', a + '/node_modules/c'})
                self.assertEqual(g.edges[a + '/node_modules/@s/b'], {a + '/node_modules/c'})
                self.assertEqual(
                    g.nodes[a + '/node_modules/@s/b'].coord, Coord('npm', '@s/b', '1.2.3')
                )
                self.assertEqual(sum(not s['incomplete'] for s in g.skipped), 2)
                self.assertFalse(any('ignored' in s['reason'] for s in g.skipped))

    def test_provenance_alias_and_workspace(self):
        entries = {
            '': {'workspaces': ['apps/*']},
            'node_modules/app': {'link': True, 'resolved': 'apps/app'},
            'apps/app': {'private': True, 'devDependencies': {'alias': 'npm:@s/real@1.2.3'}},
            'node_modules/alias': dict(package('@s/real'), name='@s/real'),
        }
        g = self.scan(entries)
        self.assertEqual(g.edges[''], {'node_modules/app'})
        self.assertEqual(g.edges['node_modules/app'], {'apps/app'})
        self.assertEqual(g.edges['apps/app'], {'node_modules/alias'})
        self.assertIsNone(g.nodes['apps/app'].coord)
        self.assertEqual(g.nodes['node_modules/alias'].coord, Coord('npm', '@s/real', '1.2.3'))
        self.assertFalse(g.skipped)

    def test_nonpublic_sources_do_not_hide_public_children(self):
        for overrides in (
            {'private': True},
            {'resolved': None},
            {'resolved': 'file:../local.tgz'},
            {'resolved': 'https://[::1'},
            {'resolved': 'http://registry.npmjs.org/a/-/a-1.2.3.tgz'},
            {'version': 'latest'},
            {'resolved': 'git+https://example.com/pkg.git'},
            {'resolved': 'https://registry.npmjs.org.evil.test/a/-/a-1.2.3.tgz'},
            {'resolved': 'https://registry.npmjs.org/b/-/b-1.2.3.tgz'},
        ):
            with self.subTest(overrides=overrides):
                g = self.scan(
                    {
                        '': {'dependencies': {'a': '*'}},
                        'node_modules/a': package('a', dependencies={'ok': '*'}, **overrides),
                        'node_modules/ok': package('ok'),
                    }
                )
                self.assertIsNone(g.nodes['node_modules/a'].coord)
                self.assertEqual(g.skipped[0]['package'], 'node_modules/a')
                self.assertEqual(g.edges['node_modules/a'], {'node_modules/ok'})
                self.assertEqual(g.nodes['node_modules/ok'].coord, Coord('npm', 'ok', '1.2.3'))

    def test_bundled_sources_follow_tarball_ancestry_not_just_nested_paths(self):
        owner = '@tailwindcss/oxide-wasm32-wasi'
        parent = f'node_modules/{owner}'
        children = [
            '@emnapi/core',
            '@emnapi/runtime',
            '@emnapi/wasi-threads',
            '@napi-rs/wasm-runtime',
            '@tybys/wasm-util',
            'tslib',
        ]
        entries = {
            '': {'dependencies': {owner: '*'}},
            parent: package(
                owner, dependencies=dict.fromkeys([*children, 'plain', 'verified'], '*')
            ),
            parent + '/node_modules/plain': {'version': '1.2.3'},
            parent + '/node_modules/verified': package('verified'),
            **{
                f'{parent}/node_modules/{name}': {'version': '1.2.3', 'inBundle': True}
                for name in children
            },
        }
        core = parent + '/node_modules/@emnapi/core'
        nested = core + '/node_modules/deep'
        entries[core]['dependencies'] = {'deep': '*'}
        entries[nested] = {'version': '1.2.3', 'inBundle': True}
        for version in (2, 3):
            with self.subTest(version=version):
                g = self.scan(entries, version)
                skips = {s['package']: s for s in g.skipped}
                for loc in [nested, *(f'{parent}/node_modules/{n}' for n in children)]:
                    self.assertIn(f'Bundled with {owner};', skips[loc]['reason'])
                    self.assertTrue(skips[loc]['incomplete'])
                    self.assertIsNone(g.nodes[loc].coord)
                self.assertIn(nested, g.edges[core])
                self.assertIn('Unknown source', skips[parent + '/node_modules/plain']['reason'])
                self.assertEqual(g.nodes[parent].coord, Coord('npm', owner, '1.2.3'))
                self.assertEqual(
                    g.nodes[parent + '/node_modules/verified'].coord,
                    Coord('npm', 'verified', '1.2.3'),
                )

    def test_orphaned_bundle_does_not_claim_an_owner(self):
        loc = 'node_modules/missing/node_modules/child'
        g = self.scan({'': {}, loc: {'version': '1.0.0', 'inBundle': True}})
        self.assertIsNone(g.nodes[loc].coord)
        self.assertTrue(
            any('does not identify its distributing package' in s['reason'] for s in g.skipped)
        )

    def test_malformed_entries_preserve_coverage(self):
        g = self.scan(
            {
                '': {'dependencies': {'ok': '*', 'missing': '*'}, 'devDependencies': []},
                '../outside': {},
                'node_modules/bad': False,
                'node_modules/ok': package('ok'),
            }
        )
        self.assertEqual(g.edges[''], {'node_modules/ok'})
        self.assertTrue(any('missing' in s['reason'] and s['incomplete'] for s in g.skipped))
        self.assertTrue(any(s['package'] == '../outside' for s in g.skipped))
        self.assertTrue(any('devDependencies' in s['reason'] for s in g.skipped))
        self.assertTrue(self.scan({}, version=1).errors)
        self.assertTrue(self.scan([]).errors)
        self.assertTrue(self.scan({}).errors)

    def test_workspace_patterns_control_implicit_roots_not_link_targets(self):
        loc, target = 'node_modules/app', 'packages/app'
        for patterns, is_root in (
            ({'packages': ['packages/*']}, True),
            (['examples/*'], False),
            ('packages/*', False),
        ):
            with self.subTest(patterns=patterns):
                graph = self.scan(
                    {
                        '': {'workspaces': patterns},
                        loc: {'link': True, 'resolved': target},
                        target: {'dependencies': {'child': '*'}},
                        'node_modules/child': package('child'),
                    }
                )
                self.assertEqual(loc in graph.edges.get('', ()), is_root)
                self.assertEqual(graph.edges[loc], {target})
                self.assertEqual(graph.edges[target], {'node_modules/child'})
                self.assertEqual(bool(graph.skipped), not is_root)

    def test_invalid_slots_do_not_hide_public_dependency(self):
        entries = {
            '': {'dependencies': {'ok': '*', 'local': '*', 'bundle': '*', 'bad': None}},
            'node_modules/ok': package('ok'),
            'node_modules/local': {'link': True, 'resolved': 'packages/missing'},
            'node_modules/bundle': {'inBundle': True, 'version': '1.0.0'},
            'node_modules/@scope': {},
        }
        graph = self.scan(entries)
        self.assertEqual(
            [node.coord for node in graph.nodes.values() if node.coord],
            [Coord('npm', 'ok', '1.2.3')],
        )
        skips = [(s['package'], s['reason']) for s in graph.skipped if s['incomplete']]
        for slot, reason in (
            ('', 'malformed dependencies dependency: bad'),
            ('node_modules/local', 'unresolved local link'),
            ('node_modules/bundle', 'does not identify its distributing package'),
            ('node_modules/@scope', 'invalid installed package location'),
        ):
            self.assertTrue(any(loc == slot and reason in why for loc, why in skips), skips)
        self.assertNotIn('node_modules/local', graph.edges)

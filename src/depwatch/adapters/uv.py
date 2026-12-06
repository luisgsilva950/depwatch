"""Read active workspace dependencies from a uv v1 lockfile."""

import sys
from collections import defaultdict, deque
from pathlib import Path

from packaging.markers import Marker, default_environment
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from ..model import Coord, Graph

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

NAME = 'uv (uv.lock, PyPI)'
_PUBLIC = ({'registry': 'https://pypi.org/simple'}, {'registry': 'https://pypi.org/simple/'})


def matches(path: Path) -> bool:
    return path.name == 'uv.lock'


def _array(value):
    if not isinstance(value, list):
        raise ValueError('Expected array')
    return value


def _active(markers, env):
    return not markers or any(Marker(marker).evaluate(env) for marker in markers)


def _inventory(graph, lock):
    env = graph.environment
    if env['python_full_version'] not in SpecifierSet(lock['requires-python']):
        raise ValueError('Python outside locked range')
    if not _active(_array(lock.get('supported-markers', [])), env):
        raise ValueError('Unsupported environment')

    members = set(_array(lock.get('manifest', {}).get('members', [])))
    packages = {}
    by_name = defaultdict(list)
    workspace = set()
    for i, row in enumerate(_array(lock['package'])):
        if not _active(_array(row.get('resolution-markers', [])), env):
            continue
        name = canonicalize_name(row['name'], validate=True)
        source = row['source']
        if not isinstance(source, dict) or len(source) != 1:
            raise ValueError('Invalid package source')
        local = source.get('editable') or source.get('virtual')
        if local and (local == '.' or name in members):
            workspace.add(i)
        version = row.get('version')
        if version is not None:
            Version(version)
        packages[i] = (name, version, source, row)
        by_name[name].append(i)

    if not workspace or members - {packages[i][0] for i in workspace}:
        raise ValueError('Missing workspace roots')

    pending = deque()
    expanded = {}

    def occurrence(parent, key, i):
        name, version, source, _ = packages[i]
        public = source in _PUBLIC and version is not None
        if key not in graph.nodes:
            graph.node(
                key,
                f'{name}@{version}' if version else name,
                Coord('PyPI', name, version) if public else None,
            )
            if not public and i not in workspace:
                graph.skip('Private, direct or unverified uv dependency.', package=name)
            pending.append((key, i))
        graph.edge(parent, key)

    for i in sorted(workspace):
        occurrence('', f'workspace[{i}]', i)
    while pending:
        parent, i = pending.popleft()
        if i in expanded:
            for child in expanded[i]:
                graph.edge(parent, child)
            continue
        children = expanded[i] = []
        row = packages[i][3]
        deps = list(_array(row.get('dependencies', [])))
        for field in ('optional-dependencies', 'dev-dependencies'):
            for entries in row.get(field, {}).values():
                deps.extend(_array(entries))
        for j, dep in enumerate(deps):
            if 'marker' in dep and not Marker(dep['marker']).evaluate(env):
                continue
            name = canonicalize_name(dep['name'], validate=True)
            candidates = [
                idx
                for idx in by_name[name]
                if ('version' not in dep or packages[idx][1] == dep['version'])
                and ('source' not in dep or packages[idx][2] == dep['source'])
            ]
            if len(candidates) != 1:
                graph.skip('Missing or ambiguous active uv dependency.', package=name)
                continue
            key = f'package[{i}]/dependency[{j}]'
            occurrence(parent, key, candidates[0])
            children.append(key)


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, 'PyPI', path, 'uv lockfile (all locked groups and extras)')
    graph.environment = default_environment()
    try:
        with path.open('rb') as stream:
            lock = tomllib.load(stream)
        revision = lock.get('revision', 0)
        if (
            type(lock['version']) is not int
            or lock['version'] != 1
            or type(revision) is not int
            or not 0 <= revision <= 5
        ):
            raise ValueError('Unsupported lock format')
        _inventory(graph, lock)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        graph.error(
            f'Invalid or unsupported uv lockfile for this environment ({type(exc).__name__}).'
        )
    return graph

"""Static inventory of Poetry 2.x lock formats, across locked groups and extras."""

import sys
from collections import defaultdict
from pathlib import Path

from packaging.markers import Marker, default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version
from poetry.core.constraints.generic import Constraint
from poetry.core.constraints.generic import parse_constraint as parse_platform
from poetry.core.constraints.version import Version as PoetryVersion
from poetry.core.constraints.version import parse_constraint

from ..model import Coord, Graph

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

NAME = 'Poetry (poetry.lock, PyPI)'
_PUBLIC = ('https://pypi.org/simple', 'https://pypi.org/simple/')
_DIRECT = {'path', 'git', 'file', 'url'}


def matches(path: Path) -> bool:
    return path.name == 'poetry.lock'


def _load(path):
    with path.open('rb') as stream:
        return tomllib.load(stream)


def _table(value):
    if not isinstance(value, dict):
        raise ValueError('Expected a TOML table.')
    return value


def _list(value):
    if not isinstance(value, list):
        raise ValueError('Expected a TOML array.')
    return value


def _requirements(entries):
    for item in _list(entries):
        req = Requirement(item)
        rule = {'version': str(req.specifier) or '*'}
        if req.url:
            rule['url'] = req.url
        if req.marker:
            rule['markers'] = str(req.marker)
        yield req.name, rule


def _roots(project, poetry):
    for group, table in [
        ('main', poetry.get('dependencies', {})),
        ('dev', poetry.get('dev-dependencies', {})),
    ]:
        for name, rule in _table(table).items():
            if name.lower() != 'python':
                yield group, name, rule
    for group, table in _table(poetry.get('group', {})).items():
        for name, rule in _table(_table(table).get('dependencies', {})).items():
            yield group, name, rule
    for name, rule in _requirements(project.get('dependencies', [])):
        yield 'main', name, rule
    for entries in _table(project.get('optional-dependencies', {})).values():
        for name, rule in _requirements(entries):
            yield 'main', name, rule


def _active(marker, env, extras):
    if marker is None:
        return True
    parsed = Marker(marker)
    return any(parsed.evaluate({**env, 'extra': extra}) for extra in ('', *extras))


def _rules(deps, env, extras):
    for group, name, spec in deps:
        name = canonicalize_name(name, validate=True)
        for rule in spec if isinstance(spec, list) else [spec]:
            rule = {'version': rule} if isinstance(rule, str) else _table(rule)
            if not _active(rule.get('markers'), env, extras):
                continue
            if not parse_constraint(rule.get('python', '*')).allows(
                PoetryVersion.parse(env['python_full_version'])
            ):
                continue
            # Poetry platform selectors use sys_platform names.
            if 'platform' in rule and not parse_platform(rule['platform']).allows(
                Constraint(env['sys_platform'])
            ):
                continue
            yield group, name, rule


def _sources(poetry):
    sources = {}
    primary = set()
    for source in _list(poetry.get('source', [])):
        source = _table(source)
        name = source['name'].lower()
        if name in sources:
            raise ValueError('Repeated Poetry source.')
        sources[name] = source.get('url') in _PUBLIC or (name == 'pypi' and 'url' not in source)
        if source.get('priority', 'primary') == 'primary' or source.get('default'):
            primary.add(name)
    return sources, all(sources[name] for name in primary)


def _connect(graph, edges, by_name, sources):
    # Source declarations can contradict a stale or hand-edited lock record.
    blocked = set()
    for parent, group, name, rule in edges:
        constraint = parse_constraint(rule.get('version', '*'))
        candidates = [
            (key, ref)
            for key, g, v, ref in by_name[name]
            if (group == '*' or g in ('*', group)) and constraint.allows(v)
        ]
        if 'source' in rule or _DIRECT.intersection(rule):
            requested = rule.get('source', '').lower()
            if _DIRECT.intersection(rule) or not sources.get(requested, requested == 'pypi'):
                if not requested or not any(ref == requested for _, ref in candidates):
                    # No matching private pin: public lookalikes are unsafe to query.
                    blocked.update(key for key, _, _, _ in by_name[name])
            if requested:
                candidates = [(key, ref) for key, ref in candidates if ref == requested]
        if len(candidates) == 1:
            graph.edge(parent, candidates[0][0])
        else:
            graph.skip('Missing or ambiguous active Poetry dependency.', package=name)
    return blocked


def _inventory(graph, lock, config, format_version):
    poetry = _table(_table(config.get('tool', {})).get('poetry', {}))
    project = _table(config.get('project', {}))
    extras = (
        set(_table(lock.get('extras', {})))
        | set(_table(poetry.get('extras', {})))
        | set(_table(project.get('optional-dependencies', {})))
    )
    env = graph.environment
    sources, implicit_public = _sources(poetry)
    roots = list(_rules(_roots(project, poetry), env, extras))
    for group, entries in _table(config.get('dependency-groups', {})).items():
        # Included groups are scanned in their own right.
        specs = [
            entry
            for entry in _list(entries)
            if not (
                isinstance(entry, dict)
                and set(entry) == {'include-group'}
                and entry['include-group'] in config['dependency-groups']
            )
        ]
        roots.extend(_rules(((group, n, r) for n, r in _requirements(specs)), env, extras))

    by_name = defaultdict(list)
    edges = [('', group, name, rule) for group, name, rule in roots]
    nodes = []
    for i, row in enumerate(_list(lock['package'])):
        name = canonicalize_name(row['name'], validate=True)
        version = str(Version(row['version']))
        if not parse_constraint(row.get('python-versions', '*')).allows(
            PoetryVersion.parse(env['python_full_version'])
        ):
            continue
        groups = _list(row['groups']) if format_version == '2.1' else ['*']
        if not groups or not all(isinstance(g, str) and g for g in groups):
            raise ValueError('Invalid Poetry groups.')
        source = _table(row['source']) if 'source' in row else None
        markers = row.get('markers')
        dep_extras = set(_table(row.get('extras', {})))
        for group in groups:
            marker = markers.get(group) if isinstance(markers, dict) else markers
            if not _active(marker, env, extras):
                continue
            key = f'package[{i}]/{group}/{name}'
            public = (
                implicit_public
                if source is None
                else (source.get('type') == 'legacy' and source.get('url') in _PUBLIC)
            )
            ref = (source.get('reference') or '').lower() if source else 'pypi'
            graph.node(key, f'{name}@{version}')
            by_name[name].append((key, group, PoetryVersion.parse(version), ref))
            nodes.append((key, name, version, public, ref))
            deps = ((group, n, r) for n, r in _table(row.get('dependencies', {})).items())
            edges.extend((key, g, n, r) for g, n, r in _rules(deps, env, dep_extras))

    blocked = _connect(graph, edges, by_name, sources)
    for key, name, version, public, ref in nodes:
        if ref in sources and not sources[ref]:
            public = False
        if public and key not in blocked:
            graph.node(key, f'{name}@{version}', Coord('PyPI', name, version))
        else:
            graph.skip('Private, direct or unverified Poetry source.', package=name)


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, 'PyPI', path, 'Poetry lockfile')
    graph.environment = default_environment()
    try:
        lock = _load(path)
        version = _table(lock['metadata']).get('lock-version')
        if version not in ('2.0', '2.1'):
            graph.error('Expected Poetry lock format 2.0 or 2.1.')
            return graph
        python_range = lock['metadata'].get('python-versions', '*')
        if not parse_constraint(python_range).allows(
            PoetryVersion.parse(graph.environment['python_full_version'])
        ):
            graph.error('The current Python is outside the locked Python range.')
            return graph
        config = {}
        manifest = path.with_name('pyproject.toml')
        if manifest.exists():
            graph.files.add(manifest)
            config = _load(manifest)
        else:
            graph.basis += ' (project roots unavailable)'
        _inventory(graph, lock, config, version)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        graph.error(f'Invalid Poetry lockfile or project metadata ({type(exc).__name__}).')
    return graph

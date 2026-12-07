"""Static, location-based analysis of npm package-lock v2/v3 files."""

import fnmatch
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ..model import Coord, Graph
from ..progress import progress

NAME = 'npm'
_PACKAGE = re.compile(r'(?:@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*')
_NUMBER = r'(?:0|[1-9][0-9]*)'
_PRE = rf'(?:{_NUMBER}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)'
_VERSION = re.compile(
    rf'{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-{_PRE}(?:\.{_PRE})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
)


def matches(path: Path) -> bool:
    return path.name == 'package-lock.json'


def _location(value):
    return (
        isinstance(value, str)
        and '\\' not in value
        and '\x00' not in value
        and all(part not in ('', '.', '..') for part in value.split('/'))
    )


def _installed_name(loc):
    parts = loc.split('/')
    if 'node_modules' not in parts:
        return None
    name = '/'.join(parts[len(parts) - 1 - parts[::-1].index('node_modules') + 1 :])
    return name if _PACKAGE.fullmatch(name) else None


def public_coordinate(record, name):
    version = record.get('version')
    if record.get('private') is True:
        return None, 'Package is marked private.'
    resolved = record.get('resolved')
    if not isinstance(resolved, str):
        return None, 'Unknown source: the lockfile does not identify the registry.'
    try:
        url = urlsplit(resolved)
    except ValueError:
        return None, 'Invalid source URL.'
    if (
        url.scheme.startswith('git')
        or url.scheme in ('ssh', 'github', 'gitlab', 'bitbucket')
        or url.path.endswith('.git')
    ):
        return None, 'Git dependency without verified public npm coordinates.'
    if url.scheme == 'file' or (not url.scheme and resolved.startswith(('.', '/'))):
        return None, 'Artifact comes from a local source.'
    authority = url.netloc.lower()
    public_registry = authority == 'registry.npmjs.org' or (
        url.scheme == 'https' and authority == 'registry.npmjs.org:443'
    )
    if url.scheme in ('http', 'https') and not public_registry and '/-/' in url.path:
        return None, 'Tarball comes from a private or alternative registry.'
    if url.scheme != 'https' or not public_registry or url.query or url.fragment:
        return None, 'Cannot attribute the source URL to the public npm registry.'
    if (
        not isinstance(name, str)
        or not _PACKAGE.fullmatch(name)
        or not isinstance(version, str)
        or not _VERSION.fullmatch(version)
    ):
        return None, 'Invalid package name or non-exact version.'
    if unquote(url.path) != f'/{name}/-/{name.split("/")[-1]}-{version}.tgz':
        return None, 'Tarball path does not confirm the package name and version.'
    return Coord(NAME, name, version), None


def _resolve(records, parent, name, peer):
    base = parent
    if peer and _installed_name(parent):
        base = parent.rpartition('node_modules/')[0].rstrip('/')
    while True:
        candidate = f'{base}/node_modules/{name}' if base else f'node_modules/{name}'
        if candidate in records:
            return candidate
        if not base:
            return None
        base = base.rpartition('/')[0]


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, NAME, path, 'lockfile')
    try:
        data = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError, RecursionError) as exc:
        graph.error(f'Cannot read npm lockfile: {exc}')
        return graph
    if (
        not isinstance(data, dict)
        or type(data.get('lockfileVersion')) is not int
        or data['lockfileVersion'] not in (2, 3)
    ):
        graph.error('Expected npm lockfileVersion 2 or 3')
        return graph
    entries = data.get('packages')
    if not isinstance(entries, dict):
        graph.error('Expected npm packages object')
        return graph
    progress(
        '📖  Reading npm lockfile v%d: %s (%d package entries)',
        data['lockfileVersion'],
        path,
        len(entries),
    )

    def skip(loc, reason, incomplete=True):
        graph.skip(reason, file=str(path), package=loc, incomplete=incomplete)

    records = {}
    for loc, record in entries.items():
        if (loc and not _location(loc)) or not isinstance(record, dict):
            skip(loc, 'malformed package location or record')
            continue
        records[loc] = record
    if '' not in records:
        graph.error('Missing or malformed npm root package')
    workspace_patterns = records.get('', {}).get('workspaces', [])
    if isinstance(workspace_patterns, dict):
        workspace_patterns = workspace_patterns.get('packages')
    if not isinstance(workspace_patterns, list) or not all(
        isinstance(p, str) for p in workspace_patterns
    ):
        skip('', 'malformed workspace patterns')
        workspace_patterns = []

    def bundled_source(loc):
        # The distributor is the enclosing non-bundled package, not necessarily
        # the immediate parent: a bundled dependency can have bundled children.
        while '/node_modules/' in loc:
            loc = loc.rsplit('/node_modules/', 1)[0]
            owner = records.get(loc)
            if owner is None or owner.get('link') is True:
                break
            if owner.get('inBundle') is not True:
                name = owner.get('name') or _installed_name(loc) or loc
                return f'Bundled with {name}; no independent registry source recorded.'
        return 'Bundled dependency; the lockfile does not identify its distributing package.'

    targets = set()
    for loc, record in records.items():
        if not loc:
            continue
        name = _installed_name(loc)
        label = record.get('name', name or loc)
        coord = None
        if record.get('link') is True:
            target = record.get('resolved')
            if _location(target) and target in records and 'node_modules' not in target.split('/'):
                targets.add(target)
            else:
                skip(loc, 'unresolved local link')
        elif (
            name
            and record.get('inBundle') is True
            and record.get('resolved') is None
            and record.get('private') is not True
        ):
            skip(loc, bundled_source(loc))
        elif name:
            coord, reason = public_coordinate(record, label)
            if reason:
                skip(loc, reason)
        elif 'node_modules' in loc.split('/'):
            skip(loc, 'invalid installed package location')
        graph.node(loc, label if isinstance(label, str) else loc, coord)

    for loc, record in records.items():
        if record.get('link') is True and loc:
            target = record.get('resolved')
            if isinstance(target, str) and target in targets:
                graph.edge(loc, target)
                # Workspace links are installed at the project root even when
                # not listed in dependencies. Other local links need a caller.
                if loc == f'node_modules/{_installed_name(loc)}' and any(
                    len(target.split('/')) == len(p.strip('/').split('/'))
                    and all(
                        fnmatch.fnmatchcase(a, b)
                        for a, b in zip(target.split('/'), p.strip('/').split('/'))
                    )
                    for p in workspace_patterns
                ):
                    graph.edge('', loc)
            continue
        local = 'node_modules' not in loc.split('/')
        fields = ['peerDependencies', 'dependencies', 'optionalDependencies']
        if local:
            fields.insert(1, 'devDependencies')
        deps = {}
        for field in fields:
            group = record.get(field, {})
            if not isinstance(group, dict):
                skip(loc, f'malformed {field}')
                continue
            for name, spec in group.items():
                if not _PACKAGE.fullmatch(name) or not isinstance(spec, str):
                    skip(loc, f'malformed {field} dependency: {name}')
                    continue
                deps[name] = field
        for name, field in deps.items():
            peer = field == 'peerDependencies'
            child = _resolve(records, loc, name, peer)
            if child is not None:
                graph.edge(loc, child)
                continue
            meta = record.get('peerDependenciesMeta', {})
            flags = meta.get(name) if isinstance(meta, dict) else None
            optional = field == 'optionalDependencies' or (
                peer and isinstance(flags, dict) and flags.get('optional') is True
            )
            skip(loc, f'{"optional " if optional else ""}unresolved {field}: {name}', not optional)
    seen = {''}
    pending = ['']
    while pending:
        for child in graph.edges.get(pending.pop(), ()):
            if child not in seen:
                seen.add(child)
                pending.append(child)
    for loc in records.keys() - seen:
        skip(loc, 'no verified dependency path from lockfile root')
    return graph

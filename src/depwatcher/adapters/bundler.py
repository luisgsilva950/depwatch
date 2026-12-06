"""Read the line-oriented Bundler 1/2/4 lock format without executing Ruby."""

import re
from collections import defaultdict

from ..model import Coord, Graph

NAME = 'RubyGems (Gemfile.lock)'
_NAME = r'[A-Za-z0-9][A-Za-z0-9_.-]*'
_SPEC = re.compile(rf'    ({_NAME}) \(([^ ()]+)\)')
_DEP = re.compile(rf'({_NAME})(?: \([^()]+\))?(!?)')
_VERSION = re.compile(r'[0-9]+(?:\.[A-Za-z0-9]+)*')
_SOURCES = {'GEM', 'GIT', 'PATH'}
_SECTIONS = _SOURCES | {'DEPENDENCIES', 'PLATFORMS', 'RUBY VERSION', 'BUNDLED WITH', 'CHECKSUMS'}


def matches(path):
    return path.name == 'Gemfile.lock'


def _sections(lines):
    sections = defaultdict(list)
    current = None
    for line in lines:
        if not line.strip():
            continue
        if line in _SECTIONS:
            if line in sections and line not in _SOURCES:
                raise ValueError('Repeated lockfile section.')
            current = []
            sections[line].append(current)
        elif current is None or not line.startswith('  '):
            raise ValueError('Unsupported lockfile section.')
        else:
            current.append(line)
    return sections


def _dependencies(lines, indent):
    for line in lines:
        match = _DEP.fullmatch(line[indent:]) if line.startswith(' ' * indent) else None
        if not match:
            raise ValueError('Invalid locked dependency.')
        yield match[1]


def _specs(lines):
    try:
        boundary = lines.index('  specs:')
    except ValueError as exc:
        raise ValueError('Missing specs in source section.') from exc
    remotes = []
    for line in lines[:boundary]:
        match = re.fullmatch(r'  ([a-z_]+): (.+)', line)
        if not match:
            raise ValueError('Malformed source metadata.')
        if match[1] == 'remote':
            remotes.append(match[2])
    public = bool(remotes) and all(
        r in ('https://rubygems.org', 'https://rubygems.org/') for r in remotes
    )
    specs = []
    for line in lines[boundary + 1 :]:
        match = _SPEC.fullmatch(line)
        if match:
            specs.append((match[1], match[2], []))
        elif specs:
            specs[-1][2].extend(_dependencies([line], 6))
        else:
            raise ValueError('Invalid locked gem specification.')
    return public, specs


def analyze(path, project):
    graph = Graph(project, 'RubyGems', path, 'Bundler lockfile')
    sections = _sections(path.read_text(encoding='utf-8-sig').splitlines())
    if 'PLATFORMS' not in sections or 'DEPENDENCIES' not in sections:
        raise ValueError('Missing required Bundler sections.')
    if 'BUNDLED WITH' in sections:
        versions = sections['BUNDLED WITH'][0]
        if len(versions) != 1 or not re.fullmatch(r'\s+[124](?:\.[0-9A-Za-z]+)+', versions[0]):
            raise ValueError('Unsupported Bundler version.')
    platforms = [p.strip() for p in sections['PLATFORMS'][0]]
    if not platforms or any(not re.fullmatch(r'[A-Za-z0-9_.-]+', p) for p in platforms):
        raise ValueError('Invalid locked platforms.')
    platforms.sort(key=len, reverse=True)
    by_name = defaultdict(list)
    parents = [('', None, list(_dependencies(sections['DEPENDENCIES'][0], 2)))]
    for source in sorted(_SOURCES):
        for index, lines in enumerate(sections[source]):
            public, specs = _specs(lines)
            for name, locked, deps in specs:
                platform = next((p for p in platforms if locked.endswith('-' + p)), None)
                version = locked.removesuffix('-' + platform) if platform else locked
                key = f'{source}/{index}/{name}@{locked}'
                if key in graph.nodes:
                    raise ValueError('Repeated gem specification.')
                coord = None
                if source == 'GEM' and public and _VERSION.fullmatch(version):
                    coord = Coord('RubyGems', name, version)
                else:
                    graph.skip('Unverified source or gem version.', package=name)
                graph.node(key, f'{name}@{locked}', coord)
                by_name[name].append((key, (source, index, version), platform))
                parents.append((key, platform, deps))
    for parent, platform, deps in parents:
        for name in deps:
            candidates = by_name[name]
            if platform:
                exact = [c for c in candidates if c[2] == platform]
                candidates = exact or [c for c in candidates if c[2] is None]
            if len({c[1] for c in candidates}) != 1:
                graph.skip('Missing or ambiguous locked dependency.', package=name)
                continue
            for key, _, _ in candidates:
                graph.edge(parent, key)
    return graph

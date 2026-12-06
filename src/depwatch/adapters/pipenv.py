"""Read Pipenv lockfile spec 6 as a flat inventory."""

import json
from pathlib import Path

from packaging.markers import (
    InvalidMarker,
    Marker,
    UndefinedComparison,
    UndefinedEnvironmentName,
    default_environment,
)
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from ..model import Coord, Graph

NAME = 'Pipenv (Pipfile.lock, PyPI)'
_INDEX_FIELDS = {'version', 'index', 'markers', 'hashes', 'extras'}


def matches(path: Path) -> bool:
    return path.name == 'Pipfile.lock'


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate field in Pipfile.lock.')
        result[key] = value
    return result


def _sources(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError('Missing Pipenv sources.')
    sources = {}
    for row in rows:
        name = row.get('name') if isinstance(row, dict) else None
        if not isinstance(name, str) or not name or name in sources:
            raise ValueError('Invalid or duplicate Pipenv source name.')
        sources[name] = row.get('url') in ('https://pypi.org/simple', 'https://pypi.org/simple/')
    return sources


def _add_pin(graph, group, name, pin, sources):
    key = f'{group}/{name}'
    if isinstance(pin, dict) and 'markers' in pin:
        try:
            marker = pin['markers']
            if not isinstance(marker, str):
                raise InvalidMarker('Expected a string.')
            if not Marker(marker).evaluate(graph.environment):
                graph.skip('Environment marker is inactive here.', package=key, incomplete=False)
                return
        except (InvalidMarker, UndefinedComparison, UndefinedEnvironmentName, ValueError, KeyError):
            graph.skip('Cannot evaluate the environment marker.', package=key)
            return
    graph.node(key, name)
    if not isinstance(pin, dict) or pin.keys() - _INDEX_FIELDS:
        graph.skip('Unsupported or non-index dependency.', package=key)
        return
    if 'index' in pin:
        index = pin['index']
        public = isinstance(index, str) and sources.get(index)
    else:
        public = all(sources.values())
    if not public:
        graph.skip('Private, unknown or ambiguous index.', package=key)
        return
    version = pin.get('version')
    if isinstance(version, str) and version.startswith('=='):
        try:
            coord = Coord('PyPI', canonicalize_name(name, validate=True), str(Version(version[2:])))
        except (InvalidName, InvalidVersion):
            pass
        else:
            graph.node(key, f'{name}@{coord.version}', coord)
            return
    graph.skip('Invalid package name or non-exact version.', package=key)


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, 'PyPI', path, 'Pipfile.lock (roots and dependency paths unavailable)')
    graph.environment = default_environment()
    try:
        data = json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
        meta = data.get('_meta') if isinstance(data, dict) else None
        spec = meta.get('pipfile-spec') if isinstance(meta, dict) else None
        if type(spec) is not int or spec != 6:
            raise ValueError('Expected Pipfile.lock spec 6.')
        sources = _sources(meta.get('sources'))
    except ValueError as exc:
        graph.error(f'Cannot read Pipenv lockfile: {exc}')
        return graph
    if 'default' not in data or 'develop' not in data:
        graph.error('Missing default or develop dependency group.')
    for group, pins in data.items():
        if group == '_meta':
            continue
        if not isinstance(pins, dict):
            graph.error('Invalid Pipenv dependency group.')
            continue
        for name, pin in pins.items():
            _add_pin(graph, group, name, pin, sources)
    return graph

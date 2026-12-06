"""Static analysis of pnpm v9 workspace importers and package snapshots."""

import posixpath
from collections import deque
from pathlib import Path

import yaml

from ..model import Graph
from .npm import public_coordinate

NAME = 'pnpm (pnpm-lock.yaml, npm)'


class LockLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise ValueError('Duplicate keys in lockfile')
        return mapping


def matches(path: Path) -> bool:
    return path.name == 'pnpm-lock.yaml'


def _inventory(graph, lock):
    importers = lock['importers']
    if not isinstance(importers, dict) or not importers:
        raise ValueError('Missing importers')
    packages = lock.get('packages', {})
    snapshots = lock.get('snapshots', {})
    if not isinstance(packages, dict) or not isinstance(snapshots, dict):
        raise ValueError('Invalid packages or snapshots')
    patched = lock.get('patchedDependencies', {})
    if not isinstance(patched, dict):
        raise ValueError('Invalid patched dependencies')
    queue = deque()
    for importer, record in importers.items():
        key = f'importer:{importer}'
        graph.node(key, importer)
        graph.edge('', key)
        queue.append((key, importer, record, True))

    expanded = {}
    while queue:
        parent, identity, record, is_importer = queue.popleft()
        if not is_importer and identity in expanded:
            for child in expanded[identity]:
                graph.edge(parent, child)
            continue
        children = []
        if not is_importer:
            expanded[identity] = children
        fields = ['dependencies', 'optionalDependencies']
        if is_importer:
            fields.append('devDependencies')
        for field in fields:
            for name, entry in record.get(field, {}).items():
                ref = entry['version'] if is_importer else entry
                if ref.startswith('link:') and is_importer:
                    target = posixpath.normpath(posixpath.join(identity, ref[5:]))
                    if target in importers:
                        graph.edge(parent, f'importer:{target}')
                        continue
                candidates = {f'{name}@{ref}', ref} & snapshots.keys()
                if len(candidates) != 1:
                    graph.skip('Local, missing or ambiguous pnpm dependency.', package=name)
                    continue
                snapshot = candidates.pop()
                base = snapshot.partition('(')[0]
                actual, _, version = base.rpartition('@')
                metadata = packages.get(base, {})
                resolution = metadata.get('resolution', {})
                coord, reason = public_coordinate(
                    {
                        'version': version,
                        'resolved': resolution.get('tarball'),
                        'private': metadata.get('private'),
                    },
                    actual,
                )
                if (
                    base in patched
                    or actual in patched
                    or 'patch_hash=' in snapshot
                    or metadata.get('patched')
                    or set(resolution) - {'tarball', 'integrity'}
                ):
                    coord, reason = None, 'Patched or unverified pnpm source.'
                if reason:
                    graph.skip(reason, package=name)
                # Each dependency slot is an occurrence; expand each snapshot once.
                key = f'dependency[{len(graph.nodes)}]'
                graph.node(key, base, coord)
                graph.edge(parent, key)
                children.append(key)
                queue.append((key, snapshot, snapshots[snapshot], False))


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, 'npm', path, 'pnpm lockfile')
    try:
        with path.open(encoding='utf-8-sig') as stream:
            lock = yaml.load(stream, Loader=LockLoader)
        if lock['lockfileVersion'] != '9.0':
            raise ValueError('Expected pnpm lockfile version 9.0')
        _inventory(graph, lock)
    except (
        OSError,
        ValueError,
        yaml.YAMLError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
    ) as exc:
        graph.error(f'Invalid or unsupported pnpm lockfile ({type(exc).__name__}).')
    return graph

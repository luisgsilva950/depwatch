"""Read a Coursier 0.1.0 JSON report without accessing its artifact files or URLs."""

import json
import re
from collections import Counter
from pathlib import Path

from ..model import Coord, Graph

NAME = 'Maven (Coursier report)'
# Literal ASCII G:A:V for ordinary, unclassified artifacts. No version expressions.
ID = r'[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*'
GAV = re.compile(rf'({ID}):({ID}):([0-9]+(?:\.[0-9]+)*)')
CENTRAL = ('https://repo1.maven.org/maven2', 'https://repo.maven.apache.org/maven2')


def matches(path: Path) -> bool:
    return path.name == 'coursier-report.json'


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('Duplicate key in Coursier report.')
        obj[key] = value
    return obj


def analyze(path, project):
    graph = Graph(project, 'Maven', path, 'Coursier 0.1.0 artifact report')
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected a regular Coursier report.')
    doc = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_keys)
    if not isinstance(doc, dict) or doc.get('version') != '0.1.0':
        raise ValueError('Expected a Coursier 0.1.0 report.')
    entries = doc.get('dependencies')
    if not isinstance(entries, list) or not entries:
        raise ValueError('Expected a nonempty Coursier artifact list.')
    counts = Counter(
        row['coord']
        for row in entries
        if isinstance(row, dict) and isinstance(row.get('coord'), str)
    )
    direct = {}
    for row in entries:
        key = row.get('coord') if isinstance(row, dict) else None
        match = GAV.fullmatch(key) if isinstance(key, str) else None
        if not match or counts[key] != 1:
            graph.skip('Missing, unsupported or ambiguous Maven coordinate.', file=project)
            continue
        group, artifact, version = match.groups()
        suffix = f'/{group.replace(".", "/")}/{artifact}/{version}/{artifact}-{version}.jar'
        url = row.get('url')
        coord = None
        if not url:
            graph.skip('Missing effective artifact URL.', file=project, package=key)
        elif not any(url == base + suffix for base in CENTRAL):
            graph.skip(
                'Not the matching public Maven Central artifact URL.', file=project, package=key
            )
        else:
            coord = Coord('Maven', f'{group}:{artifact}', version)
        graph.node(key, key, coord)
        direct[key] = row.get('directDependencies')

    children = set()
    for parent, edges in direct.items():
        if not isinstance(edges, list):
            graph.skip('Missing or malformed directDependencies.', file=project, package=parent)
            continue
        for child in edges:
            if not isinstance(child, str) or child not in direct:
                graph.skip('Unresolved direct dependency.', file=project, package=parent)
                continue
            graph.edge(parent, child)
            children.add(child)
    for root in direct.keys() - children:
        graph.edge('', root)
    return graph

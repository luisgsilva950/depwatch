from __future__ import annotations

import os
from collections import deque
from pathlib import Path
from urllib.parse import quote

from . import osv
from .adapters import ADAPTERS
from .progress import progress

IGNORE = {
    '.git',
    '.hg',
    '.svn',
    'node_modules',
    '.venv',
    'venv',
    'env',
    '.tox',
    '.nox',
    '.eggs',
    '__pycache__',
    'build',
    'dist',
    'target',
    '.next',
    '.cache',
}


def _discover(target, errors):
    if target.is_file():
        for adapter in ADAPTERS:
            if adapter.matches(target):
                yield adapter, target
                return
        return
    if not target.is_dir():
        return
    groups = {a: [] for a in ADAPTERS}

    def unreadable(exc):
        errors.append({'project': None, 'message': f'❌  Cannot read directory: {exc.filename}'})

    for count, (parent, dirs, names) in enumerate(os.walk(target, onerror=unreadable), 1):
        if count % 500 == 0:
            progress('🧭  Discovery: %d directories visited; checking %s', count, parent)
        if 'pyvenv.cfg' in names:
            dirs.clear()
            continue
        dirs[:] = sorted(d for d in dirs if d not in IGNORE and not d.endswith('.spdx.json.nuget'))
        for name in sorted(names):
            path = Path(parent, name)
            for adapter in ADAPTERS:
                if adapter.matches(path):
                    if path.is_symlink() or not path.is_file():
                        errors.append(
                            {
                                'project': None,
                                'message': f'⚠️  Skipped symlink or non-regular file: {path}',
                            }
                        )
                    else:
                        groups[adapter].append(path)
                        progress('📍  Found %s manifest: %s', adapter.NAME, path)
                    break
    for adapter, candidates in groups.items():
        choose = getattr(adapter, 'roots', None)
        for path in sorted(choose(candidates) if choose else candidates):
            yield adapter, path


def _parents(graph):
    parents = {'': None}
    queue = deque([''])
    while queue:
        parent = queue.popleft()
        for child in sorted(graph.edges.get(parent, ())):
            if child not in parents:
                parents[child] = parent
                queue.append(child)
    return parents


def _path(graph, parents, key):
    if key not in parents:
        return []
    labels = []
    while key is not None:
        labels.append(graph.nodes[key].label)
        key = parents[key]
    return labels[::-1]


def scan(target: Path, tree=False):
    target = target.absolute()
    base = target if target.is_dir() else target.parent
    errors, graphs = [], []
    for adapter, path in _discover(target, errors):
        project = path.relative_to(base).as_posix()
        progress('📂  Checking %s project: %s', adapter.NAME, path, divider=True)
        try:
            graph = adapter.analyze(path, project)
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(
                {
                    'project': project,
                    'message': f'❌  Cannot read scan target ({type(exc).__name__}).',
                }
            )
            progress('❌  Cannot read %s (%s).', path, type(exc).__name__)
            continue
        graphs.append(graph)
        for error in graph.errors:
            progress('%s — %s', error, project)
        progress(
            '📋  Parsed %s: occurrences=%d, not found=%d, skipped=%d, errors=%d',
            project,
            len(graph.nodes) - 1,
            len(graph.unavailable),
            len(graph.skipped),
            len(graph.errors),
        )
    if not graphs and not errors:
        why = 'Path does not exist' if not target.exists() else 'No supported manifest found'
        errors.append(
            {
                'project': None,
                'message': f'⚠️  {why}: {target}. Expected requirements*.txt, package-lock.json, Pipfile.lock, Gemfile.lock, poetry.lock, uv.lock, pnpm-lock.yaml, *.spdx.json or coursier-report.json.',
            }
        )

    records, failures = osv.lookup(n.coord for g in graphs for n in g.nodes.values() if n.coord)
    projects, findings, skipped, unavailable = [], [], [], []
    for graph in graphs:
        errors.extend({'project': graph.project, 'message': msg} for msg in graph.errors)
        skipped.extend(graph.skipped)
        unavailable.extend(graph.unavailable)
        parents = None
        info = dict(
            id=graph.project,
            ecosystem=graph.ecosystem,
            entry=graph.project,
            basis=graph.basis,
            environment=graph.environment,
            files=sorted(os.path.relpath(p, base) for p in graph.files),
            occurrences=len(graph.nodes) - 1,
        )
        if tree:
            info['nodes'] = {
                k: (f'{n.coord.name}@{n.coord.version}' if n.coord else n.label)
                for k, n in sorted(graph.nodes.items())
            }
            info['edges'] = {k: sorted(v) for k, v in sorted(graph.edges.items())}
        projects.append(info)
        failed_here = set()
        for key, node in sorted(graph.nodes.items()):
            c = node.coord
            if c is None:
                continue
            if c in failures and c not in failed_here:
                failed_here.add(c)
                errors.append(
                    dict(
                        project=graph.project,
                        message=failures[c],
                        ecosystem=c.ecosystem,
                        package=c.name,
                        version=c.version,
                    )
                )
            if not records[c]:
                continue
            if parents is None:
                parents = _parents(graph)
            path_labels = _path(graph, parents, key)
            for record in sorted(records[c]):
                findings.append(
                    dict(
                        id=record,
                        type='malware' if record.startswith('MAL-') else 'vulnerability',
                        category='Known malware'
                        if record.startswith('MAL-')
                        else 'Other OSV advisory',
                        link='https://osv.dev/vulnerability/' + quote(record, safe=''),
                        ecosystem=c.ecosystem,
                        package=c.name,
                        version=c.version,
                        project=graph.project,
                        occurrence=key,
                        path=path_labels,
                    )
                )
    complete = not errors and not any(s['incomplete'] for s in skipped)
    return dict(
        schema_version=1,
        projects=projects,
        findings=findings,
        errors=errors,
        coverage=dict(
            complete=complete,
            unique_queries=len(records),
            successful_queries=len(records) - len(failures),
            skipped=skipped,
            not_found=unavailable,
        ),
    )


def exit_code(report):
    if not report['coverage']['complete']:
        return 2
    if selection := report.get('filters'):
        return int(selection['malware'] > 0)
    return int(any(f['id'].startswith('MAL-') for f in report['findings']))

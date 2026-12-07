"""Read pip inputs as data. Only reconstructed, source-free requirements reach pip."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tokenize
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from packaging.markers import UndefinedComparison, UndefinedEnvironmentName, default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from depwatcher.model import Coord, Graph
from depwatcher.progress import progress

NAME = 'Python'
_INDEX = 'https://pypi.org/simple'
_INCLUDE = re.compile(r'^(?:-([rc])\s*|--(requirement|constraint)(?:=|\s+))(.+)$')
_HASH = re.compile(r'\s+--hash(?:=|\s+)(sha256|sha384|sha512):([a-fA-F0-9]+)$')
_NAME = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$')
_MARKER_ERRORS = (UndefinedComparison, UndefinedEnvironmentName, InvalidVersion, KeyError)


def matches(path: Path) -> bool:
    return bool(re.fullmatch(r'requirements(?:[-_.][^/]*)?\.txt', path.name, re.I))


def _lines(path):
    if not path.is_file():
        raise ValueError('Not a regular file.')
    start, buf = 1, ''
    with tokenize.open(path) as stream:
        for number, raw in enumerate(stream, 1):
            raw = raw.rstrip('\r\n')
            if not buf:
                start = number
            if raw.endswith('\\') and not raw.lstrip().startswith('#'):
                buf += raw[:-1]
                continue
            text = re.sub(r'(^|\s+)#.*$', '', buf + raw).strip()
            buf = ''
            if text:
                yield start, text
        if buf:
            raise ValueError('Line continuation at end of file.')


def _include(path, text):
    match = _INCLUDE.fullmatch(text)
    if not match:
        return None
    args = shlex.split(match[3])
    if (
        len(args) != 1
        or not args[0]
        or re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', args[0])
        or args[0].startswith(('-', '~', 'file:', '//', '\\\\'))
        or '$' in args[0]
    ):
        raise ValueError('Non-local or unsupported include.')
    return (path.parent / args[0]).resolve(), match[1] == 'c' or match[2] == 'constraint'


_READ_ERRORS = (ValueError, SyntaxError, OSError, RuntimeError)


def roots(candidates: list[Path]) -> list[Path]:
    # Reverse DFS finish order visits source components before their consumers' inclusions.
    # In a cycle this selects one representative, not zero. Shared includes need not be roots.
    paths = {p.resolve(): p for p in sorted(candidates)}
    children, order = {}, []
    for first in paths:
        stack = [(first, False)]
        while stack:
            path, finished = stack.pop()
            if finished:
                order.append(path)
            elif path not in children:
                children[path] = []
                try:
                    for _, text in _lines(path):
                        try:
                            ref = _include(path, text)
                        except _READ_ERRORS:
                            continue
                        if ref:
                            children[path].append(ref[0])
                except _READ_ERRORS:
                    pass  # analyze reports the diagnostic with the including location.
                stack.append((path, True))
                stack.extend((p, False) for p in reversed(children[path]))
    covered, result = set(), []
    for path in reversed(order):
        if path not in paths or path in covered:
            continue
        result.append(paths[path])
        todo = [path]
        while todo:
            current = todo.pop()
            if current not in covered:
                covered.add(current)
                todo.extend(children[current])
    return sorted(result)


@dataclass
class _Entry:
    req: Requirement
    source: Path
    line: int
    constraint: bool
    hashes: list[str]

    @property
    def name(self):
        return canonicalize_name(self.req.name)

    def render(self):
        # Markers have been evaluated for this interpreter. Never pass their arbitrary
        # quoted strings through pip's requirements-file option/environment parser.
        extras = '[' + ','.join(sorted(self.req.extras)) + ']' if self.req.extras else ''
        return ' '.join([f'{self.name}{extras}{self.req.specifier}', *self.hashes])


def _source_name(text, directory):
    egg = re.search(r'[#&]egg=([A-Za-z0-9_.-]+)', text)
    if egg:
        return canonicalize_name(egg[1])
    try:
        req = Requirement(text)
        if req.url:
            return canonicalize_name(req.name)
    except InvalidRequirement:
        pass
    leaf = text.split('#', 1)[0].split('?', 1)[0].rstrip('/').rsplit('/', 1)[-1]
    try:
        if leaf.endswith('.whl'):
            return parse_wheel_filename(leaf)[0]
        if leaf.endswith(('.tar.gz', '.zip')):
            return parse_sdist_filename(leaf)[0]
    except ValueError:
        pass
    if text == '.':
        leaf = directory.name
    if (text.startswith(('.', '/')) or '/' not in text) and _NAME.fullmatch(leaf):
        return canonicalize_name(leaf)
    return ''


def _read_inputs(graph):
    entries, blocked, seen, active = [], set(), set(), set()
    ambiguous, require_hashes = False, False
    # Iterative walk: the same file can legitimately be included both as -r and as -c.
    stack = [(graph.entry.resolve(), False, graph.entry, None, False)]

    def skip(reason, name='', incomplete=True):
        graph.skip(reason, file=path, line=line, package=name, incomplete=incomplete)

    while stack:
        path, constraint, source, number, leaving = stack.pop()
        if leaving:
            active.remove(path)
            continue
        if path in active:
            graph.skip('Local include cycle detected.', file=source, line=number)
            continue
        if (path, constraint) in seen:
            continue
        seen.add((path, constraint))
        active.add(path)
        stack.append((path, constraint, source, number, True))
        includes = []
        try:
            if number is not None:
                progress(
                    '📄  Reading %s: %s (from %s:%d)',
                    'constraints' if constraint else 'requirements',
                    path,
                    source,
                    number,
                )
            else:
                progress('📄  Reading requirements: %s', path)
            for line, text in _lines(path):
                try:
                    ref = _include(path, text)
                except _READ_ERRORS:
                    skip('Invalid or non-local include; the package source is unknown.')
                    ambiguous = True
                    continue
                if ref:
                    includes.append((*ref, path, line, False))
                    continue
                if text == '--require-hashes':
                    require_hashes = True
                    continue
                if text.startswith('-'):
                    if re.fullmatch(
                        r'(?:-i\s*|--(?:extra-)?index-url(?:=|\s+))https://pypi\.org/simple/?', text
                    ):
                        continue
                    if re.match(r'^(?:-e|--editable(?:=|\s))', text):
                        text = re.sub(r'^(?:-e\s*|--editable(?:=|\s+))', '', text)
                        name = _source_name(text, path.parent)
                        if name:
                            blocked.add(name)
                        skip('Editable, local, or VCS installs are not supported.', name)
                    elif text in ('--pre', '--prefer-binary') or re.fullmatch(
                        r'--(?:no-binary|only-binary|trusted-host)(?:=|\s+)[^\s]+', text
                    ):
                        skip('This pip option does not apply to public wheel resolution.')
                    else:
                        skip(
                            'Unsupported index, source, or pip option; the package source is ambiguous.'
                        )
                        ambiguous = True
                    continue
                hashes = []
                while match := _HASH.search(text):
                    if len(match[2]) != int(match[1][3:]) // 4:
                        break
                    hashes.append(f'--hash={match[1]}:{match[2]}')
                    text = text[: match.start()].rstrip()
                try:
                    req = Requirement(text)
                except InvalidRequirement:
                    name = _source_name(text, path.parent)
                    if name:
                        blocked.add(name)
                    skip(
                        'Invalid requirement or unsupported local path, VCS reference, URL, or option.',
                        name,
                    )
                    continue
                name = canonicalize_name(req.name)
                try:
                    if req.marker and not req.marker.evaluate({'extra': ''}):
                        skip('Environment marker is inactive here.', name, False)
                        continue
                except _MARKER_ERRORS:
                    skip('Cannot evaluate the environment marker.', name)
                    continue
                # A bare name can coincide with a local project. Do not turn its
                # name into a public lookup just because pip runs in an empty cwd.
                if (
                    not req.url
                    and not req.specifier
                    and any(
                        (base / req.name / manifest).is_file()
                        for base in {path.parent, graph.entry.parent}
                        for manifest in ('pyproject.toml', 'setup.py', 'setup.cfg')
                    )
                ):
                    blocked.add(name)
                    skip(
                        'This name also identifies an installable local project; the source is ambiguous.',
                        name,
                    )
                    continue
                if req.url or (
                    not req.specifier and req.name.lower().endswith(('.whl', '.zip', '.tar.gz'))
                ):
                    blocked.add(name)
                    alias = _source_name(text, path.parent)
                    if alias:
                        blocked.add(alias)
                    skip(
                        'Direct URL, VCS reference, or local file cannot be attributed to PyPI.',
                        alias or name,
                    )
                    continue
                if any('+' in s.version for s in req.specifier):
                    blocked.add(name)
                    skip('Local version without a verifiable public source.', name)
                    continue
                try:
                    for spec in req.specifier:
                        if spec.operator == '===':
                            Version(
                                spec.version
                            )  # Never forward arbitrary strings to pip's file parser.
                except InvalidVersion:
                    skip('Cannot verify this arbitrary version on PyPI.', name)
                    continue
                entries.append(_Entry(req, path, line, constraint, list(reversed(hashes))))
            graph.files.add(path)
        except _READ_ERRORS:
            graph.skip(
                'Missing, unreadable, or invalid file; the package source is unknown.',
                file=source,
                line=number,
            )
            ambiguous = True
        stack.extend(reversed(includes))
    public = []
    for entry in entries:
        if ambiguous or entry.name in blocked:
            graph.skip(
                'Ambiguous source; not sent to PyPI or OSV.',
                file=entry.source,
                line=entry.line,
                package=entry.name,
            )
        else:
            public.append(entry)
    return public, blocked, require_hashes


# --only-binary governs index candidates, not PEP 508 direct references in wheel
# metadata. Guard pip's InstallRequirement boundary in the isolated child, before
# fetching/preparing dependencies (also those activated by an extra). No target
# code is imported. Keep this boundary covered when increasing the supported pip range.
_PIP_GUARD = """
from pathlib import Path
from pip._internal.req import constructors
from pip._vendor.packaging.utils import canonicalize_name
from pip._internal.exceptions import InstallationError
from pip._internal.req.req_install import InstallRequirement
_excluded = Path('excluded.txt')
_blocked = set(_excluded.read_text(encoding='ascii').splitlines()) if _excluded.exists() else set()
def _deny(name):
    with open('denied.txt', 'a', encoding='ascii') as f:
        f.write(canonicalize_name(name) + chr(10))
    raise InstallationError('❌  depwatcher: cannot verify the package source.')
def _check(req):
    if req is not None and (req.url or canonicalize_name(req.name) in _blocked):
        _deny(req.name)
    return req
# Capture the name even when pip's own public-index check rejects the parsed
# dependency before constructing an InstallRequirement. Do not save its URL.
_parse = constructors.get_requirement
def _parse_public(text):
    return _check(_parse(text))
constructors.get_requirement = _parse_public
_setattr = InstallRequirement.__setattr__
def _index_wheel_only(self, key, value):
    if key == 'req':
        _check(value)
    if key == 'link' and value is not None and not (
        value.is_wheel and value.scheme == 'https' and value.netloc == 'files.pythonhosted.org'
    ):
        if self.req is not None:
            _deny(self.req.name)
        raise InstallationError('❌  depwatcher: only public PyPI wheels are allowed.')
    _setattr(self, key, value)
InstallRequirement.__setattr__ = _index_wheel_only

# A denied or unreachable index can also make pip report "no matching
# distribution". Do not count that as a conclusive lookup.
from pip._internal.network.session import PipSession
from pip._vendor.requests.exceptions import RequestException
_request = PipSession.request
def _observe_index(self, method, url, *args, **kwargs):
    try:
        response = _request(self, method, url, *args, **kwargs)
    except RequestException:
        Path('transport-error').touch()
        raise
    if response.status_code >= 400 and not (
        url.startswith('https://pypi.org/simple/') and response.status_code in (404, 410)
    ):
        Path('transport-error').touch()
    return response
PipSession.request = _observe_index

# Re-run resolution without dependency edges for which pip already reported
# no compatible wheel. Keep the wheel metadata intact to reconstruct those
# edges (and query their pins) in the graph. Other specs/URLs still go to pip.
_missing_file = Path('unavailable.txt')
if _missing_file.exists():
    from pip._internal.resolution.resolvelib.factory import Factory
    _missing = set(_missing_file.read_text(encoding='ascii').splitlines())
    _from_spec = Factory.make_requirements_from_spec
    def _remaining_specs(self, specifier, *args, **kwargs):
        req = _parse(specifier)
        if not req.url and canonicalize_name(req.name) + str(req.specifier) in _missing:
            _check(req)
            return ()
        return _from_spec(self, specifier, *args, **kwargs)
    Factory.make_requirements_from_spec = _remaining_specs
"""


class _OriginError(RuntimeError):
    def __init__(self, names):
        super().__init__('Resolution stopped: cannot verify the source of a dependency.')
        self.names = names


class _VersionNotFound(RuntimeError):
    """No compatible public wheel matched the requirement."""

    def __init__(self, requirement):
        self.key = _requirement_key(requirement)
        super().__init__(
            f'No matching version found for {requirement} among compatible public PyPI wheels.'
        )


def _requirement_key(req):
    return canonicalize_name(req.name) + str(req.specifier)


def _pip_error(stderr, code) -> RuntimeError:
    # Never echo pip's raw output: it may include URLs and credentials.
    stderr.seek(0)
    log = stderr.read(65537)
    if len(log) <= 65536 and log and not re.search(rb'^WARNING:', log, re.M):
        last = log.rstrip().rsplit(b'\n', 1)[-1]
        match = re.fullmatch(
            rb'ERROR: No matching distribution found for '
            rb'([a-zA-Z0-9][a-zA-Z0-9._-]*(?:\[[a-zA-Z0-9._,-]+\])?'
            rb'(?:[<>=!~][a-zA-Z0-9.!*+,<>=~_-]+)?)(?: \(from [^\r\n]+\))?',
            last,
        )
        if match:
            try:
                return _VersionNotFound(Requirement(match[1].decode('ascii')))
            except InvalidRequirement:
                pass
    return RuntimeError(
        f'pip resolution failed (exit {code}). Check the requirements, constraints, and compatible wheels on public PyPI.'
    )


def resolve(
    requirements, constraints, project_dir, require_hashes=False, *, excluded=(), unavailable=()
) -> dict:
    """Resolve sanitized requirements. Failure leaves known direct pins usable by analyze."""
    parent = Path(tempfile.gettempdir()).resolve()
    project_dir = project_dir.resolve()
    if parent.is_relative_to(project_dir):
        parent = Path.home().resolve()
        if parent.is_relative_to(project_dir):
            raise RuntimeError('No temporary directory available outside the project.')
    try:
        with tempfile.TemporaryDirectory(prefix='depwatcher-', dir=parent) as directory:
            cwd = Path(directory)
            args = [
                sys.executable,
                '-I',
                '-c',
                _PIP_GUARD + '\nimport runpy; runpy.run_module("pip", run_name="__main__")',
                '--isolated',
                '--disable-pip-version-check',
                '--no-input',
                '--no-cache-dir',
                'install',
                '--dry-run',
                '--ignore-installed',
                '--only-binary=:all:',
                '--index-url',
                _INDEX,
                '--retries',
                '1',
                '--timeout',
                '12',
                '--report',
                'report.json',
                '-r',
                'req.txt',
            ]
            if unavailable:
                (cwd / 'unavailable.txt').write_text('\n'.join(unavailable), encoding='ascii')
            (cwd / 'req.txt').write_text('\n'.join(requirements) + '\n', encoding='utf-8')
            if excluded:
                (cwd / 'excluded.txt').write_text('\n'.join(sorted(excluded)), encoding='ascii')
            if constraints:
                (cwd / 'constraints.txt').write_text(
                    '\n'.join(constraints) + '\n', encoding='utf-8'
                )
                args += ['-c', 'constraints.txt']
            if require_hashes:
                args.append('--require-hashes')
            # An allowlist, not just --isolated: discard proxy, netrc, pip, Python,
            # dynamic loader and credential overrides; PIP_CONFIG_FILE disables all files.
            env = {
                'HOME': directory,
                'USERPROFILE': directory,
                'TMPDIR': directory,
                'PIP_CONFIG_FILE': os.devnull,
                'PATH': os.defpath,
            }
            if os.name == 'nt':
                env['SYSTEMROOT'] = os.environ['SYSTEMROOT']
            with tempfile.TemporaryFile(dir=cwd) as stderr:
                run = subprocess.run(
                    args,
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr,
                    timeout=180,
                )
                denied = cwd / 'denied.txt'
                if denied.exists():
                    raise _OriginError(denied.read_text(encoding='ascii').splitlines())
                if run.returncode:
                    if (cwd / 'transport-error').exists():
                        raise RuntimeError(
                            'Could not access the public index or a required package file.'
                        )
                    raise _pip_error(stderr, run.returncode)
            report = json.loads((cwd / 'report.json').read_text(encoding='utf-8'))
            if not isinstance(report, dict):
                raise RuntimeError('Invalid pip report.')
            return report
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('pip resolution timed out.') from exc
    except (OSError, ValueError) as exc:
        raise RuntimeError('Cannot run pip or read its report.') from exc


def _pin(req):
    for spec in req.specifier:
        if spec.operator in ('==', '===') and '*' not in spec.version:
            try:
                version = Version(spec.version)
                if req.specifier.contains(version, prereleases=True):
                    return str(version)
            except InvalidVersion:
                pass
    return None


def _pins(req, constraints):
    versions = {
        v
        for v in constraints.get(canonicalize_name(req.name), ())
        if req.specifier.contains(v, prereleases=True)
    }
    if version := _pin(req):
        versions.add(version)
    return versions


def _note_missing(graph, req, message, entry, parent):
    graph.unavailable.append(
        dict(
            project=graph.project,
            package=canonicalize_name(req.name),
            file=str(entry.source) if entry else '',
            line=entry.line if entry else None,
            parent=parent,
            reason=f'⚠️  {message}',
        )
    )


def _edge(graph, parent, name, version):
    key = f'{name}=={version}'
    graph.node(key, key, Coord('PyPI', name, version))
    graph.edge(parent, key)
    return key


def _packages_from_report(graph, report, blocked):
    if (
        not isinstance(report, dict)
        or report.get('version') != '1'
        or not isinstance(report.get('install'), list)
    ):
        raise RuntimeError('Unsupported pip report format.')
    environment = report.get('environment')
    if not isinstance(environment, dict) or not all(
        isinstance(v, str) for v in environment.values()
    ):
        raise RuntimeError('Invalid environment in the pip report.')
    graph.environment.update(environment)
    packages = {}
    for item in report['install']:
        try:
            meta = item['metadata']
            name = canonicalize_name(meta['name']) if _NAME.fullmatch(meta['name']) else None
            version = Version(meta['version'])
            if not name:
                raise ValueError
            url = urlsplit(item.get('download_info', {}).get('url', ''))
            if (
                version.local
                or item.get('is_direct') is not False
                or url.scheme != 'https'
                or url.netloc != 'files.pythonhosted.org'
                or not url.path.lower().endswith('.whl')
            ):
                blocked.add(name)
                graph.skip('Cannot verify the package source in the pip report.', package=name)
                continue
            if name in packages:
                raise ValueError
            dependencies = meta.get('requires_dist', [])
            extras = meta.get('provides_extra', [])
            if (
                not isinstance(dependencies, list)
                or not isinstance(extras, list)
                or not all(isinstance(x, str) for x in extras)
            ):
                raise ValueError
            deps = []
            for raw in dependencies:
                try:
                    deps.append(Requirement(raw))
                except InvalidRequirement:
                    graph.skip('Invalid Requires-Dist entry in package metadata.', package=name)
                    continue
            packages[name] = (str(version), {canonicalize_name(e) for e in extras}, deps)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise RuntimeError('Invalid package metadata in the pip report.') from exc
    return packages


def _link_packages(graph, packages, direct, blocked, missing, pins):
    # Keep extras on the *request occurrence*. A parent that requested plain A
    # must not acquire a path through A[feature]'s optional dependency.
    queue = deque(('', e.req, e) for e in direct)
    selected, edges = {}, defaultdict(set)
    while queue:
        parent, req, entry = queue.popleft()
        name = canonicalize_name(req.name)
        if req.url:
            blocked.add(name)
            graph.skip(
                'Direct reference in package metadata; cannot verify its source.', package=name
            )
            continue
        if name in blocked:
            continue
        data = packages.get(name)
        if not data or not req.specifier.contains(data[0], prereleases=True):
            absent = missing.get(_requirement_key(req))
            if absent:
                _note_missing(graph, req, absent, entry, parent)
            else:
                graph.skip(
                    'Active dependency missing or incompatible in the pip report.',
                    package=name,
                    file=entry.source if entry else '',
                    line=entry.line if entry else None,
                )
            for version in _pins(req, pins):
                key = f'{name}=={version}'
                selected[key] = Coord('PyPI', name, version)
                edges[parent].add(key)
            continue
        version, provided, deps = data
        extras = provided & {canonicalize_name(e) for e in req.extras}
        suffix = '[' + ','.join(sorted(extras)) + ']' if extras else ''
        key = f'{name}{suffix}=={version}'
        edges[parent].add(key)
        if key in selected:
            continue
        selected[key] = Coord('PyPI', name, version)
        contexts = [{**graph.environment, 'extra': extra} for extra in ('', *sorted(extras))]
        for dep in deps:
            try:
                if not dep.marker or any(dep.marker.evaluate(context) for context in contexts):
                    queue.append((key, dep, None))
            except _MARKER_ERRORS:
                graph.skip(
                    'Cannot evaluate an environment marker in package metadata.', package=name
                )

    # A later edge can reveal an ambiguous origin. Publish only reachable,
    # verified occurrences, after all active metadata has been inspected.
    todo, published = [''], {''}
    while todo:
        parent = todo.pop()
        for key in sorted(edges.get(parent, ())):
            if selected[key].name in blocked:
                continue
            graph.edge(parent, key)
            if key not in published:
                graph.node(key, key, selected[key])
                published.add(key)
                todo.append(key)


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, NAME, path, 'resolved_environment')
    graph.environment.update(default_environment())
    entries, blocked, hashes = _read_inputs(graph)
    direct = [e for e in entries if not e.constraint]
    if not direct:
        return graph
    constraints = [e for e in entries if e.constraint]
    missing = {}
    pinned = defaultdict(set)
    for entry in constraints:
        if not entry.req.extras and (version := _pin(entry.req)):
            pinned[entry.name].add(version)
    try:
        for entry in constraints:
            if entry.req.extras:
                graph.skip(
                    'pip does not allow extras in constraints.',
                    file=entry.source,
                    line=entry.line,
                    package=entry.name,
                )
                raise RuntimeError('Invalid constraint; resolution did not run.')
        remaining = direct
        limits = [e.render() for e in constraints]
        hashes = hashes or any(e.hashes for e in entries)
        packages = {}
        while remaining:
            progress(
                '🐍  Resolving %s with pip: %d active requirements, %d constraints; public PyPI wheels only.',
                project,
                len(remaining),
                len(limits),
            )
            try:
                report = resolve(
                    [e.render() for e in remaining],
                    limits,
                    path.parent,
                    hashes,
                    excluded=blocked,
                    unavailable=missing,
                )
            except _VersionNotFound as exc:
                if exc.key in missing:
                    raise RuntimeError(
                        'pip could not resolve the remaining dependency graph.'
                    ) from exc
                missing[exc.key] = str(exc)
                progress('⚠️  %s — %s', exc, project)
                remaining = [e for e in remaining if _requirement_key(e.req) != exc.key]
                continue
            packages = _packages_from_report(graph, report, blocked)
            break
        _link_packages(graph, packages, direct, blocked, missing, pinned)
    except RuntimeError as exc:
        if isinstance(exc, _OriginError):
            blocked.update(exc.names)
            for name in sorted(set(exc.names)):
                graph.skip('Source blocked during resolution; not sent to OSV.', package=name)
        graph.error(str(exc))
        for entry in direct:
            if entry.name in blocked:
                continue
            versions = _pins(entry.req, pinned)
            for version in versions:
                _edge(graph, '', entry.name, version)
            if absent := missing.get(_requirement_key(entry.req)):
                _note_missing(graph, entry.req, absent, entry, '')
                continue
            graph.skip(
                'Transitive dependencies were not checked.'
                if versions
                else 'The version and transitive dependencies were not checked.',
                file=entry.source,
                line=entry.line,
                package=entry.name,
            )
    return graph

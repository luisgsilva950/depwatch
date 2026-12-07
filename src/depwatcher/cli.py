from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from importlib.metadata import version
from importlib.resources import files
from itertools import chain
from pathlib import Path

from . import news, osv, schedule_cli
from .adapters import ADAPTERS
from .alerts import AlertStore, display_alerts, malware_count
from .core import exit_code, scan
from .filters import filter_findings
from .progress import progress, progress_to
from .progress import safe_text as _safe


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, add_help=False, **kwargs)
        self._positionals.title = '📍  Arguments'
        self._optionals.title = '⚙️  Options'
        self.add_argument('-h', '--help', action='help', help='❓  Show this help and exit.')

    def format_usage(self):
        return '🧭  ' + super().format_usage()

    def format_help(self):
        return '🧭  ' + super().format_help()

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f'❌  {self.prog}: {_safe(message)}\n')


def _parser():
    p = Parser(
        prog='depwatcher',
        description='🔎  Check project dependencies for known malware and other OSV advisories.',
    )
    p.add_argument(
        '--version',
        action='version',
        version=f'%(prog)s {version("depwatcher")}',
        help='📦  Show the installed version and exit.',
    )
    p.add_argument(
        '--zsh-plugin', action='store_true', help='🐚  Print the optional Zsh completion plugin.'
    )
    sub = p.add_subparsers(dest='command', title='🛠️  Commands', metavar='COMMAND')
    s = sub.add_parser('scan', help='🔎  Scan a file or directory.')
    s.add_argument(
        'path',
        nargs='?',
        default='.',
        metavar='PATH',
        help='📁  Manifest, inventory (*.spdx.json or coursier-report.json) or directory (default: current directory).',
    )
    s.add_argument(
        '--tree', action='store_true', help='🌳  Show the dependency tree for each project.'
    )
    s.add_argument(
        '--format',
        choices=('text', 'json'),
        default='text',
        help='📄  Report format (default: text).',
    )
    s.add_argument(
        '--type',
        choices=('malware', 'vulnerability'),
        action='append',
        help='🔎  Show this finding type (repeatable; does not change the malware exit code).',
    )
    s.add_argument(
        '--severity',
        choices=osv.LEVELS,
        action='append',
        help='🎚️  Show this exact OSV severity (repeatable; fetches advisory details).',
    )
    news_parser = sub.add_parser('news', help='Read today’s public security advisory highlights.')
    news_parser.add_argument('--all', action='store_true', help='Include other advisories.')
    sub.add_parser('ecosystems', help='📦  List the supported ecosystems.')
    alerts = sub.add_parser('alerts', help='🚨  Review unread local malware detections.')
    alerts.add_argument(
        '--quiet', action='store_true', help='🔕  Print nothing if no alerts are pending.'
    )
    alerts.add_argument(
        '--ack', action='store_true', help='✅  Acknowledge the alerts displayed by this command.'
    )
    schedule_cli.register(sub)
    return p


def _tree(project):
    nodes, edges = project['nodes'], project['edges']
    seen = set()
    stack = [('', 0)]
    while stack:
        key, depth = stack.pop()
        label = _safe(nodes[key])
        icon = '📦' if depth else '🌳'
        print('  ' * depth + f'{icon}  {label}' + (' (already shown)' if key in seen else ''))
        if key not in seen:
            seen.add(key)
            stack.extend((child, depth + 1) for child in reversed(edges.get(key, ())))
    for key in nodes.keys() - seen:
        print('  ⚠️  No path from root: ' + _safe(nodes[key]))


def _final_report(report):
    coverage = report['coverage']
    projects = report['projects']
    total = coverage['unique_queries']
    done = coverage['successful_queries']
    status = '✅  Scan complete' if coverage['complete'] else '⚠️  Scan incomplete'
    print('\n--------\n\n📋  Final scan report')
    print(
        f'{status} · {len(projects)} project{"s" if len(projects) != 1 else ""} · OSV lookups: {done}/{total}'
    )
    findings = report['findings']
    malware = sum(f['type'] == 'malware' for f in findings)
    print(
        f'📊  Finding occurrences shown: {len(findings)} · known malware: {malware}'
        f' · other OSV advisories: {len(findings) - malware}'
    )
    detected = report.get('filters', {}).get('malware', malware)
    if detected:
        print('🚨  Known malware detected. Review the affected packages and dependency paths.')
    elif not coverage['complete']:
        print('🧩  Coverage has gaps. Review the diagnostics above before trusting this scan.')
    elif total:
        print('🛡️  No known malware detected in the checked packages.')
    if selection := report.get('filters'):
        print(
            f'🔎  Filters: showing {len(report["findings"])}/{selection["total"]} finding occurrences · malware before filtering: {selection["malware"]}'
        )
    if not findings:
        if not total:
            print('ℹ️  No package coordinates to check against OSV.')
        elif done == 0:
            print('⚠️  No OSV lookup completed; no verdict is available.')
        elif selection and selection['total']:
            print('ℹ️  No findings match the selected filters.')
        elif coverage['complete']:
            print('ℹ️  No advisories found in the checked packages.')
        else:
            print(
                'ℹ️  No advisories found in the checked packages. Unchecked dependencies remain unknown.'
            )
    for f in findings:
        icon = '🚨' if f['id'].startswith('MAL-') else '⚠️'
        print(
            f'{icon}  {f["category"]}: {_safe(f["id"])} — {_safe(f["ecosystem"])} {_safe(f["package"])}@{_safe(f["version"])}'
        )
        if 'severity' in f:
            print(f'  🎚️  Severity: {f["severity"]}')
        print(f'  📁  Project: {_safe(f["project"])}; occurrence: {_safe(f["occurrence"])}')
        print('  🧭  Path: ' + (' → '.join(map(_safe, f['path'])) or 'unavailable'))
        print('  🔗  ' + f['link'])


def _text(report, target):
    coverage = report['coverage']
    projects = report['projects']
    base = (target if target.is_dir() else target.parent).absolute()
    real_base = base.resolve()

    def local_file(name, project_dir):
        path = Path(os.path.normpath(base / name))
        for root in (base, real_base):
            parent = root / project_dir
            if path.is_relative_to(parent):
                return _safe(path.relative_to(parent))
        return _safe(path)

    diagnostics = defaultdict(list)
    for error in report['errors']:
        package = (
            f' ({_safe(error["package"])}@{_safe(error["version"])})' if 'package' in error else ''
        )
        diagnostics[error['project']].append(_safe(error['message']) + package)
    for skip in chain(coverage['skipped'], coverage['not_found']):
        where = local_file(skip['file'], Path(skip['project']).parent) if skip['file'] else ''
        if where and skip['line'] is not None:
            where += f':{skip["line"]}'
        context = ' · '.join(filter(None, (_safe(skip['package']), where)))
        reason = _safe(skip['reason'])
        diagnostics[skip['project']].append(f'{reason} — {context}' if context else reason)

    for project in projects:
        env = project['environment']
        if project['basis'] == 'resolved_environment':
            platform = ' '.join(
                filter(None, (env.get('platform_system'), env.get('platform_machine')))
            )
            basis = ' '.join(filter(None, ('Python', env.get('python_full_version'), platform)))
        else:
            basis = f'{project["ecosystem"]} {project["basis"]}'
        n = project['occurrences']
        print(
            f'\n📁  {_safe(project["id"])} — {_safe(basis)} · {n} occurrence{"s" if n != 1 else ""}'
        )
        directory = Path(project['entry']).parent
        includes = [local_file(f, directory) for f in project['files'] if f != project['entry']]
        if includes:
            print('  📄  Includes: ' + ', '.join(includes))
        for message in diagnostics.pop(project['id'], ()):
            print(f'  {message}')
        if 'nodes' in project:
            _tree(project)
    # Discovery and unreadable manifests may have no project graph.
    for project_id, messages in diagnostics.items():
        print(f'\n📁  {_safe(project_id or "Discovery")}')
        for message in messages:
            print(f'  {message}')

    _final_report(report)


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command in ('schedule', 'menubar'):
        return schedule_cli.dispatch(args, parser)
    if args.zsh_plugin:
        sys.stdout.write(
            files('depwatcher').joinpath('depwatcher.plugin.zsh').read_text(encoding='utf-8')
        )
        return 0
    if args.command == 'alerts':
        return display_alerts(args.quiet, args.ack)
    if args.command == 'news':
        result = news.digest()
        print(result.render(show_all=args.all))
        if result.other_count and not args.all:
            print('View all: depwatcher news --all')
        return 0 if result.complete else 2
    if args.command == 'ecosystems':
        for adapter in ADAPTERS:
            print(f'📦  {adapter.NAME}')
        return 0
    if args.command != 'scan':
        parser.print_help()
        return 0
    target = Path(args.path)
    with progress_to(sys.stderr):
        progress('🔎  Scanning: %s', target.absolute(), divider=True)
        report = scan(target, args.tree)
        if args.type or args.severity:
            filter_findings(report, args.type or [], args.severity or [])
        code = exit_code(report)
        if count := malware_count(report):
            progress('🚨  Known malware detected: %d finding occurrence(s) before filters.', count)
            try:
                AlertStore().record(target, count, report['coverage']['complete'])
            except (OSError, RuntimeError) as exc:
                progress('⚠️  Cannot save the malware alert: %s', exc)
        progress('🏁  Scan finished · exit code %d', code, divider=True)
    if args.format == 'json':
        json.dump(report, sys.stdout, ensure_ascii=True, allow_nan=False)
        print()
    else:
        _text(report, target)
    return code

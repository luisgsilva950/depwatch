"""CLI controls for the macOS schedule. No platform imports on the scan path."""

import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
from importlib import import_module
from pathlib import Path

from .display_time import local_timestamp
from .progress import safe_text


def interval(value):
    match = re.fullmatch(r'([1-9][0-9]{0,5})([mhd])', value)
    if match:
        seconds = int(match[1]) * {'m': 60, 'h': 3600, 'd': 86400}[match[2]]
        if 60 <= seconds <= 365 * 86400:
            return seconds
    raise argparse.ArgumentTypeError('⏱️  Use a whole interval from 1m to 365d, e.g. 30m or 6h.')


def register(commands):
    menu = commands.add_parser('menubar', help='🖥️  Open the macOS menu bar controls.')
    menu.add_argument(
        '--background',
        action='store_true',
        help='Start the menu in the current login session and return to the terminal.',
    )
    schedule = commands.add_parser('schedule', help='⏱️  Manage recurring macOS scans.')
    actions = schedule.add_subparsers(dest='action', required=True, metavar='ACTION')
    setup = actions.add_parser('set', help='⚙️  Save a scan target, filters, and interval.')
    setup.add_argument(
        '--every',
        required=True,
        type=interval,
        metavar='INTERVAL',
        help='⏱️  Interval, e.g. 30m, 6h or 1d.',
    )
    setup.add_argument(
        'scan_args',
        nargs=argparse.REMAINDER,
        metavar='-- scan PATH [OPTIONS]',
        help='🔎  Scan to save; runs without a shell.',
    )
    actions.add_parser('enable', help='▶️  Enable the saved schedule.')
    actions.add_parser('disable', help='⏸️  Disable the schedule without deleting its settings.')
    actions.add_parser('run', help='🔎  Run the saved scan now and save its report.')
    status = actions.add_parser('status', help='📋  Show the schedule and latest result.')
    status.add_argument(
        '--format', choices=('text', 'json'), default='text', help='📄  Status format.'
    )


def _show(status):
    enabled, loaded = status['enabled'], status['loaded']
    print('⏱️  Schedule: ' + ('enabled' if enabled else 'disabled'))
    if enabled != loaded:
        print(
            '⚠️  LaunchAgent state differs from the saved schedule: '
            + ('loaded' if loaded else 'not loaded')
        )
    if config := status['config']:
        print(f'📁  Target: {safe_text(config["path"])}')
        print(f'🔁  Interval: {config["interval"] // 60} min')
        print(
            f'🔎  Types: {", ".join(config["types"]) or "all"} · severities: {", ".join(config["severities"]) or "all"} · tree: {config["tree"]}'
        )
    else:
        print('ℹ️  No scan configured.')
    if last := status['last']:
        verdict = {0: 'complete without known malware', 1: 'known malware', 2: 'incomplete'}.get(
            last['code'], 'execution failed'
        )
        print(f'📋  Last attempt: {local_timestamp(last["finished_at"])} · {verdict}')
        if reason := last.get('reason'):
            print(safe_text(reason))
    print(f'📄  Report location: {safe_text(status["report_path"])}')


_MENU_LABEL = 'io.depwatcher.menubar'


def _background_menu():
    label = _MENU_LABEL
    domain = f'gui/{os.getuid()}'
    service = f'{domain}/{label}'

    def launchctl(*args):
        return subprocess.run(['/bin/launchctl', *args], capture_output=True, text=True)

    # kickstart without -k leaves an already running menu alone, including one
    # installed as a login item. Do not install or replace a persistent agent.
    if launchctl('kickstart', service).returncode == 0:
        return
    with tempfile.TemporaryDirectory() as directory:
        plist = Path(directory) / f'{label}.plist'
        executable = Path(sys.executable).with_name('depwatcher')
        plist.write_bytes(
            plistlib.dumps({'Label': label, 'ProgramArguments': [str(executable), 'menubar']})
        )
        loaded = launchctl('bootstrap', domain, str(plist))
        # Another invocation can register the same label before our bootstrap.
        started = launchctl('kickstart', service)
        if started.returncode:
            reason = loaded.stderr.strip() or started.stderr.strip()
            raise RuntimeError(f'Cannot start the menu in this macOS login session: {reason}')


def dispatch(args, parser):
    if sys.platform != 'darwin':
        parser.error('Menu bar and scheduling controls require macOS.')
    try:
        if args.command == 'menubar':
            if args.background:
                _background_menu()
                print('Menu bar launch requested. You can close this terminal.')
                return 0
            return import_module('.menubar', __package__).main()
        schedule = import_module('.scheduler', __package__).Schedule()
        if args.action == 'set':
            command = args.scan_args
            if command[:1] == ['--']:
                command = command[1:]
            if command[:1] != ['scan']:
                parser.error('Expected -- scan PATH [OPTIONS] after the interval.')
            scan = parser.parse_args(command)
            target = Path(scan.path).expanduser().resolve()
            if not (target.is_file() or target.is_dir()):
                parser.error(f'Scan target is not a file or directory: {target}')
            schedule.configure(
                dict(
                    interval=args.every,
                    path=str(target),
                    types=scan.type or [],
                    severities=scan.severity or [],
                    tree=scan.tree,
                )
            )
            print('💾  Schedule saved.')
        elif args.action == 'enable':
            schedule.enable()
            print('▶️  Scheduled scans enabled.')
        elif args.action == 'disable':
            schedule.disable()
            print('⏸️  Scheduled scans disabled.')
        elif args.action == 'run':
            return schedule.run()
        else:
            status = schedule.status()
            if args.format == 'json':
                print(json.dumps(status, ensure_ascii=True, allow_nan=False))
            else:
                _show(status)
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print(f'❌  {safe_text(exc)}', file=sys.stderr)
        return 2
    return 0

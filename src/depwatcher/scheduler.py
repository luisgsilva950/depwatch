"""Per-user launchd schedule. This module is loaded only on macOS."""

import fcntl
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .alerts import malware_count
from .osv import LEVELS


def _json(path):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return None


def _save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


_HOME_SCOPE_ERROR = (
    'A recurring scan cannot cover a directory containing your home directory. '
    'Choose your home directory, a project directory or manifest instead.'
)


def _is_home_ancestor(target):
    try:
        info = target.stat()
    except FileNotFoundError:
        return False  # Let the scanner report a disappeared project as incomplete.
    home = Path.home().resolve()
    # Compare directory identities: macOS may accept several spellings of the same name.
    home_info = home.stat()
    if os.path.samestat(info, home_info):
        return False
    return any(os.path.samestat(info, directory.stat()) for directory in home.parents)


class Schedule:
    def __init__(
        self, *, state_dir=None, launch_agents_dir=None, label='io.depwatch.scan', executable=None
    ):
        library = Path.home() / 'Library'
        self.root = Path(state_dir or library / 'Application Support/depwatch/schedule')
        self.plist = Path(launch_agents_dir or library / 'LaunchAgents') / (label + '.plist')
        self.label = label
        self.exe = str(executable or Path(sys.executable).with_name('depwatcher'))
        self.domain = f'gui/{os.getuid()}'
        self.service = f'{self.domain}/{label}'
        self.config_path = self.root / 'config.json'
        self.report = self.root / 'latest.json'
        self.log = self.root / 'latest.log'
        self.last = self.root / 'last-run.json'

    @contextmanager
    def _lock(self, name, blocking=True):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.root / name).open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError as exc:
                raise RuntimeError('A saved scan is already running.') from exc
            yield

    def _ctl(self, *args, probe=False):
        try:
            result = subprocess.run(
                ['/bin/launchctl', *args], capture_output=True, text=True, timeout=15, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f'launchctl {args[0]} timed out; check schedule status.') from exc
        if result.returncode == 0:
            return result.stdout
        message = (result.stderr or result.stdout).strip()
        if probe and 'Could not find service' in message:
            return None
        raise RuntimeError(f'launchctl {args[0]}: {message or result.returncode}')

    def _loaded(self):
        info = self._ctl('print', self.service, probe=True)
        if info is None:
            return False
        # Never boot out a service registered by some other app with our label.
        if f'path = {self.plist}' not in {line.strip() for line in info.splitlines()}:
            raise RuntimeError(f'LaunchAgent label already in use: {self.label}')
        return True

    def _owned(self):
        try:
            description = plistlib.loads(self.plist.read_bytes())
        except FileNotFoundError:
            return False
        except plistlib.InvalidFileException as exc:
            raise ValueError(f'Unrecognized LaunchAgent: {self.plist}') from exc
        if (
            self.plist.is_symlink()
            or not isinstance(description, dict)
            or description.get('Label') != self.label
            or description.get('Comment') != 'Managed by depwatch'
        ):
            raise RuntimeError(f'Refusing to replace an unmanaged LaunchAgent: {self.plist}')
        return True

    def _install(self, config):
        if not os.access(self.exe, os.X_OK):
            raise ValueError(f'Cannot execute depwatcher: {self.exe}')
        self.plist.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _save(
            self.plist,
            plistlib.dumps(
                dict(
                    Label=self.label,
                    Comment='Managed by depwatch',
                    ProgramArguments=[self.exe, 'schedule', 'run'],
                    StartInterval=config['interval'],
                    WorkingDirectory=str(self.root),
                    ProcessType='Background',
                    Umask=0o077,
                )
            ),
        )
        self._ctl('bootstrap', self.domain, str(self.plist))

    def _history_path(self, target):
        key = hashlib.sha256(os.fsencode(target)).hexdigest()
        return self.root / f'history-{key}.json'

    def status(self):
        with self._lock('settings.lock'):
            config = _json(self.config_path)
            history = None
            if config:
                target = Path(config['path'])
                try:
                    target = target.resolve()
                except (OSError, RuntimeError):
                    pass  # No history key; the last attempt is still available.
                else:
                    history = _json(self._history_path(target))
            return dict(
                enabled=self._owned(),
                loaded=self._loaded(),
                config=config,
                history=history or [],
                last=_json(self.last),
                report_path=str(self.report),
                log_path=str(self.log),
            )

    @staticmethod
    def validate_config(config):
        interval = config['interval']
        if type(interval) is not int or not (60 <= interval <= 31536000):
            raise ValueError('Choose an interval from 1 minute to 365 days.')
        if (
            not Path(config['path']).is_absolute()
            or not Path(config['path']).exists()
            or type(config['tree']) is not bool
            or not set(config['types']) <= {'malware', 'vulnerability'}
            or not set(config['severities']) <= set(LEVELS)
        ):
            raise ValueError('Invalid saved scan target or options.')
        if _is_home_ancestor(Path(config['path'])):
            raise ValueError(_HOME_SCOPE_ERROR)

    def configure(self, config):
        self.validate_config(config)
        interval = config['interval']
        with self._lock('settings.lock'):
            previous = _json(self.config_path)
            enabled = self._owned()
            if not enabled or (previous and interval == previous['interval']):
                _save(self.config_path, json.dumps(config).encode())
                return
            loaded = self._loaded()
            old_plist = self.plist.read_bytes()
            if loaded:
                self._ctl('bootout', self.service)
            try:
                self._install(config)
                _save(self.config_path, json.dumps(config).encode())
            except (OSError, RuntimeError, ValueError):
                if self._loaded():
                    self._ctl('bootout', self.service)
                _save(self.plist, old_plist)
                if loaded:
                    self._ctl('bootstrap', self.domain, str(self.plist))
                raise

    def enable(self):
        with self._lock('settings.lock'):
            config = _json(self.config_path)
            if not config:
                raise ValueError('Configure the scan target and interval first.')
            if _is_home_ancestor(Path(config['path'])):
                raise ValueError(_HOME_SCOPE_ERROR)
            enabled = self._owned()
            if self._loaded():
                if not enabled:
                    raise RuntimeError('Loaded agent has no managed plist; disable it first.')
                return
            try:
                self._install(config)
            except (OSError, RuntimeError, ValueError):
                if not enabled and self._owned():
                    self.plist.unlink()
                raise

    def disable(self):
        with self._lock('settings.lock'):
            enabled = self._owned()
            if self._loaded():
                self._ctl('bootout', self.service)
            if enabled:
                self.plist.unlink()

    def run(self):
        with self._lock('running.lock', blocking=False):
            config = _json(self.config_path)
            if not config:
                raise ValueError('Configure the scan target and interval first.')
            try:
                target = Path(config['path']).resolve()
                reason = _HOME_SCOPE_ERROR if _is_home_ancestor(target) else None
            except (OSError, RuntimeError):
                reason = (
                    'Cannot verify the scope of the saved scan target. '
                    'Check access or choose an accessible project directory or manifest.'
                )
            if reason:
                summary = dict(
                    code=2,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    reason=reason,
                )
                with self._lock('settings.lock'):
                    self.log.write_text(reason + '\n')
                    _save(self.last, json.dumps(summary).encode())
                print(reason, file=sys.stderr)
                return 2
            args = [self.exe, 'scan', str(target), '--format', 'json']
            for option, values in [
                ('--type', config['types']),
                ('--severity', config['severities']),
            ]:
                for value in values:
                    args.extend([option, value])
            if config['tree']:
                args.append('--tree')
            code = None
            count = None
            try:
                with tempfile.NamedTemporaryFile(dir=self.root, mode='w+b', delete=False) as out:
                    temp = Path(out.name)
                    try:
                        with self.log.open('wb') as log:
                            result = subprocess.run(args, stdout=out, stderr=log, check=False)
                        out.seek(0)
                        if result.returncode not in (0, 1, 2) or not out.read(1):
                            raise RuntimeError(f'Scan produced no usable report; see {self.log}')
                        out.seek(0)
                        report = json.load(out)
                        if (
                            not isinstance(report, dict)
                            or not isinstance(report.get('findings'), list)
                            or not isinstance(report.get('coverage'), dict)
                        ):
                            raise ValueError(f'Invalid scan report; see {self.log}')
                        observed = malware_count(report)
                        os.replace(temp, self.report)
                        code = result.returncode
                        count = observed
                    finally:
                        temp.unlink(missing_ok=True)
            finally:
                summary = dict(code=code, finished_at=datetime.now(timezone.utc).isoformat())
                with self._lock('settings.lock'):
                    path = self._history_path(target)
                    history = _json(path) or []
                    history.append({**summary, 'malware': count})
                    _save(path, json.dumps(history[-50:]).encode())
                    _save(self.last, json.dumps(summary).encode())
            return code

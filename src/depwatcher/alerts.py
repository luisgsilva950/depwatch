"""Unread local alerts, shared by foreground scans, the menu and interactive shells."""

import os
import sqlite3
import sys
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .display_time import local_timestamp
from .progress import safe_text


def malware_count(report):
    if 'filters' in report:
        count = report['filters']['malware']
        if type(count) is not int or count < 0:
            raise ValueError('Invalid pre-filter malware count.')
        return count
    return sum(f['id'].startswith('MAL-') for f in report['findings'])


class AlertStore:
    def __init__(self, directory=None):
        if directory is None:
            if sys.platform == 'darwin':
                base = Path.home() / 'Library' / 'Application Support'
            else:
                base = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local' / 'state')
            directory = base / 'depwatch' / 'alerts'
        self.path = Path(directory) / 'pending.sqlite3'

    @contextmanager
    def _connection(self, mode):
        try:
            uri = self.path.resolve().as_uri() + '?mode=' + mode
            with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
                yield db
        except sqlite3.Error as exc:
            raise RuntimeError(f'Cannot access local malware alerts: {exc}') from exc

    def record(self, target, count, complete):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self._connection('rwc') as db:
            db.execute(
                'CREATE TABLE IF NOT EXISTS pending (path TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, malware INTEGER NOT NULL, complete INTEGER NOT NULL, finished_at TEXT NOT NULL)'
            )
            db.execute(
                'INSERT OR REPLACE INTO pending (path,id,malware,complete,finished_at) VALUES(?,?,?,?,?)',
                (
                    str(Path(target).resolve()),
                    uuid4().hex,
                    count,
                    int(complete),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def pending(self):
        if not self.path.exists():
            return []
        with self._connection('ro') as db:
            # A second process can open the DB during its first CREATE TABLE.
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pending'"
            ).fetchone():
                return []
            db.row_factory = sqlite3.Row
            return [
                {**row, 'complete': bool(row['complete'])}
                for row in db.execute('SELECT * FROM pending ORDER BY finished_at DESC, path')
            ]

    def acknowledge(self, notices):
        if notices:
            with self._connection('rw') as db:
                db.executemany('DELETE FROM pending WHERE id=?', ((n['id'],) for n in notices))


def display_alerts(quiet=False, acknowledge=False):
    store = AlertStore()
    try:
        notices = store.pending()
        if not notices and not quiet:
            print('ℹ️  No pending malware alerts.')
        for n in notices:
            status = 'complete' if n['complete'] else 'incomplete'
            print(
                f'🚨  Known malware: {n["malware"]} finding occurrence(s) · {safe_text(n["path"])} · scan {status} · {local_timestamp(n["finished_at"])}'
            )
        if acknowledge:
            if notices:
                sys.stdout.flush()
                store.acknowledge(notices)
                print('✅  Displayed alerts acknowledged.')
        elif notices:
            print('📋  After review, acknowledge with: depwatcher alerts --ack')
    except (OSError, RuntimeError) as exc:
        print(f'⚠️  {safe_text(exc)}', file=sys.stderr)
        return 2
    return 0

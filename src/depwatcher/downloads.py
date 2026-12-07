"""Best-effort download measurements for public advisory package identities only."""

import json
import os
import re
import sqlite3
from concurrent.futures import Future
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import cache
from http.client import HTTPException
from itertools import islice
from pathlib import Path
from threading import Lock, Thread
from time import monotonic, time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPErrorProcessor, Request, build_opener

_NPM = re.compile(r'(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*')
_PIP = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?')
_MAX_BYTES = 256 * 1024
_REQUESTS_PER_PROVIDER = 12
_PROVIDER_SECONDS = 4
_workers = {}
_workers_lock = Lock()


def _today():
    return datetime.now(timezone.utc).date()


def _name(eco, name):
    if not isinstance(name, str):
        return None
    if eco == 'npm' and len(name) <= 214 and _NPM.fullmatch(name):
        if name not in ('node_modules', 'favicon.ico'):
            return name
    if eco == 'pip' and len(name) <= 128 and _PIP.fullmatch(name):
        return re.sub(r'[-_.]+', '-', name).lower()
    return None


def _count(value):
    return type(value) is int and value >= 0


def _requests(eco, names):
    if eco == 'npm':
        names = sorted(names)
        base = 'https://api.npmjs.org/downloads/point/last-month/'
        plain = (n for n in names if not n.startswith('@'))
        while batch := list(islice(plain, 128)):
            yield batch, base + ','.join(batch)
        for n in names:
            if n.startswith('@'):
                yield [n], base + quote(n, safe='')
    else:
        for n in sorted(names):
            yield [n], f'https://pypistats.org/api/packages/{n}/overall?mirrors=false'


def _measure(eco, names, data, days):
    if not isinstance(data, dict):
        return {}
    if eco == 'npm':
        results = {}
        for name in names:
            row = data if len(names) == 1 else data.get(name)
            if (
                isinstance(row, dict)
                and row.get('package') == name
                and row.get('start') == days[0]
                and row.get('end') == days[-1]
                and _count(row.get('downloads'))
            ):
                results[name] = row['downloads']
        return results

    # The recent endpoint has no window dates. Require every complete UTC day
    # exactly once instead of trusting the age of the provider's latest import.
    name = names[0]
    if (
        data.get('type') != 'overall_downloads'
        or _name('pip', data.get('package')) != name
        or not isinstance(data.get('data'), list)
    ):
        return {}
    daily = {}
    for row in data['data']:
        if not isinstance(row, dict) or row.get('category') != 'without_mirrors':
            continue
        day = row.get('date')
        if day in days:
            if day in daily or not _count(row.get('downloads')):
                return {}
            daily[day] = row['downloads']
    return {name: sum(daily.values())} if len(daily) == len(days) else {}


def _remaining(deadline):
    left = deadline - monotonic()
    if left <= 0:
        raise TimeoutError('download metrics deadline expired')
    return left


class _ProviderStatus(HTTPErrorProcessor):
    def https_response(self, request, response):
        # Canonical provider URLs never need a redirect. urllib's default
        # redirect handler drains the intermediate body outside our read budget.
        if 300 <= response.code < 400:
            raise HTTPError(
                request.full_url, response.code, response.msg, response.info(), response
            )
        return super().https_response(request, response)


@cache
def _opener():
    return build_opener(_ProviderStatus)


def _fetch(url, deadline):
    request = Request(url, headers={'Accept': 'application/json', 'User-Agent': 'depwatcher'})
    try:
        response = _opener().open(request, timeout=min(2, _remaining(deadline)))
    except HTTPError as exc:
        exc.close()  # Also close errors arriving after the caller's deadline.
        raise
    with response:
        raw = bytearray()
        while True:
            _remaining(deadline)
            part = response.read1(min(64 * 1024, _MAX_BYTES + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
            if len(raw) > _MAX_BYTES:
                raise ValueError('oversized download metrics response')
    return json.loads(raw)


def _bounded_fetch(eco, url, deadline):
    # DNS, TLS and HTTP headers can block before a response object exists.
    # A stranded call owns its provider's only slot but cannot hold up exit,
    # other providers, or later refreshes. Only the caller publishes results.
    outcome = Future()

    def run():
        try:
            outcome.set_result(_fetch(url, deadline))
        except BaseException as exc:
            outcome.set_exception(exc)

    with _workers_lock:
        previous = _workers.get(eco)
        if previous is not None and previous.is_alive():
            raise TimeoutError('download provider already busy')
        _remaining(deadline)
        worker = Thread(target=run, daemon=True)
        worker.start()
        _workers[eco] = worker
    worker.join(max(0, deadline - monotonic()))
    if worker.is_alive():
        raise TimeoutError('download metrics deadline expired')
    _remaining(deadline)
    return outcome.result()


def _retry_at(value):
    if value and value.isascii() and value.isdigit() and len(value) <= 10:
        return time() + int(value)
    if value:
        try:
            return parsedate_to_datetime(value).timestamp()
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    return time() + 3600


def _cache_path():
    root = os.environ.get('XDG_CACHE_HOME') or Path.home() / '.cache'
    return Path(root) / 'depwatcher' / 'news-downloads.sqlite3'


def _cached(day):
    try:
        path = _cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path, timeout=0.1)) as db, db:
            db.execute(
                'CREATE TABLE IF NOT EXISTS counts '
                '(day TEXT, eco TEXT, name TEXT, n INTEGER, PRIMARY KEY(day, eco, name))'
            )
            db.execute('CREATE TABLE IF NOT EXISTS limits (eco TEXT PRIMARY KEY, until REAL)')
            db.execute('DELETE FROM counts WHERE day < ?', (day,))
            rows = db.execute('SELECT eco, name, n FROM counts WHERE day = ?', (day,))
            counts = {(e, n): c for e, n, c in rows if _count(c)}
            blocked = dict(db.execute('SELECT eco, until FROM limits WHERE until > ?', (time(),)))
            return counts, blocked
    except (OSError, sqlite3.Error, RuntimeError):
        return {}, {}


def _save(day, fresh, limits):
    if not fresh and not limits:
        return
    try:
        with closing(sqlite3.connect(_cache_path(), timeout=0.1)) as db, db:
            db.executemany(
                'INSERT OR REPLACE INTO counts VALUES (?, ?, ?, ?)',
                ((day, e, n, c) for (e, n), c in fresh.items() if c < 2**63),
            )
            db.executemany('INSERT OR REPLACE INTO limits VALUES (?, ?)', limits.items())
    except (OSError, sqlite3.Error, RuntimeError):
        pass  # An unwritable cache must not suppress measurements from this request.


def monthly_downloads(packages: set[tuple[str, str]]) -> dict[tuple[str, str], int]:
    """Return known all-version counts for the preceding 30 complete UTC days."""
    originals = {key: (key[0], name) for key in packages if (name := _name(*key))}
    if not originals:
        return {}
    today = _today()
    day = today.isoformat()
    days = [(today - timedelta(days=i)).isoformat() for i in range(30, 0, -1)]
    counts, blocked = _cached(day)
    missing = set(originals.values()) - counts.keys()
    fresh = {}
    limits = {}
    for eco in ('npm', 'pip'):
        if eco in blocked:
            continue
        deadline = monotonic() + _PROVIDER_SECONDS
        batches = _requests(eco, (n for e, n in missing if e == eco))
        for names, url in islice(batches, _REQUESTS_PER_PROVIDER):
            try:
                data = _bounded_fetch(eco, url, deadline)
            except HTTPError as exc:
                if exc.code == 404:
                    continue
                if exc.code == 429 or (exc.code == 503 and exc.headers.get('Retry-After')):
                    limits[eco] = _retry_at(exc.headers.get('Retry-After'))
                break
            except (OSError, HTTPException, ValueError, RecursionError):
                break
            fresh.update(((eco, n), c) for n, c in _measure(eco, names, data, days).items())
    _save(day, fresh, limits)
    counts.update(fresh)
    return {original: counts[key] for original, key in originals.items() if key in counts}

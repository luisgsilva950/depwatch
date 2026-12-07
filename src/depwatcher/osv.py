"""Synchronous OSV client with a per-scan cache."""

import json
from collections.abc import Iterable
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from .model import Coord
from .progress import progress

URL = 'https://api.osv.dev/v1/querybatch'
BATCH_SIZE = 100
MAX_RESPONSE = 8 * 1024 * 1024


def request_batch(queries: list[dict]) -> dict:
    req = Request(
        URL,
        data=json.dumps({'queries': queries}).encode(),
        headers={'Content-Type': 'application/json', 'User-Agent': 'depwatcher/0.1'},
    )
    return _read_json(req)


def _read_json(req):
    with urlopen(req, timeout=15) as response:
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError('❌  OSV response exceeds the client size limit.')
    return json.loads(raw)


LEVELS = ('none', 'low', 'medium', 'high', 'critical', 'unknown')
_VECTORS = {'CVSS_V2': CVSS2, 'CVSS_V3': CVSS3, 'CVSS_V4': CVSS4}


def advisory_detail(identifier):
    url = 'https://api.osv.dev/v1/vulns/' + quote(identifier, safe='')
    progress('📡  OSV severity: GET %s', url)
    detail = _read_json(Request(url, headers={'User-Agent': 'depwatcher/0.1'}))
    if not isinstance(detail, dict) or detail.get('id') != identifier:
        raise ValueError('❌  Invalid OSV advisory detail.')
    return detail


def _rating(entry):
    levels = []
    for item in entry.get('severity', []):
        parse = _VECTORS.get(item['type'])
        if parse:
            levels.append(parse(item['score']).severities()[0].lower())
    if levels:
        return max(levels, key=LEVELS.index)
    for field in ('database_specific', 'ecosystem_specific'):
        label = entry.get(field, {}).get('severity')
        if isinstance(label, str):
            level = label.lower()
            if level == 'moderate':
                level = 'medium'
            if level in LEVELS:
                return level
    return None


def severity(detail, ecosystem, package):
    try:
        levels = set()
        for entry in detail.get('affected', []):
            coord = entry.get('package', {})
            if coord.get('ecosystem') == ecosystem and coord.get('name') == package:
                levels.add(_rating(entry))
        # Do not borrow a score from an unrelated package or version range.
        if len(levels) == 1 and None not in levels:
            return levels.pop()
        return _rating(detail) or 'unknown'
    except (CVSSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError('❌  Invalid OSV severity data.') from exc


def _page(queries):
    data = request_batch(queries)
    rows = data.get('results') if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) != len(queries):
        raise ValueError('❌  Unexpected OSV result count or format.')
    return rows


def _row(row):
    if not isinstance(row, dict) or ('error' in row):
        raise ValueError('❌  Invalid OSV result.')
    vulns = row.get('vulns', [])  # OSV returns {} when no advisories match.
    token = row.get('next_page_token', '')
    error = None
    if not isinstance(token, str):
        token = ''
        error = '❌  Invalid OSV result page.'
    if not isinstance(vulns, list):
        return [], token, '❌  Invalid OSV result page.'
    ids = []
    for item in vulns:
        if isinstance(item, dict) and isinstance(item.get('id'), str) and item['id'].strip():
            ids.append(item['id'])
        else:
            error = '❌  Invalid OSV advisory ID.'
    return ids, token, error


def lookup(coordinates: Iterable[Coord]) -> tuple[dict[Coord, set[str]], dict[Coord, str]]:
    records = {coord: set() for coord in sorted(set(coordinates))}
    keys = list(records)
    errors = {}
    if not keys:
        progress('ℹ️  OSV request skipped: no public package coordinates to check.', divider=True)
    batches = (len(keys) + BATCH_SIZE - 1) // BATCH_SIZE
    for offset in range(0, len(keys), BATCH_SIZE):
        pending = {c: '' for c in keys[offset : offset + BATCH_SIZE]}
        seen = {c: set() for c in pending}
        batch = offset // BATCH_SIZE + 1
        page = 0
        while pending:
            queries = [
                dict(
                    package={'ecosystem': c.ecosystem, 'name': c.name},
                    version=c.version,
                    **({'page_token': token} if token else {}),
                )
                for c, token in pending.items()
            ]
            page += 1
            progress(
                '📡  OSV batch %d/%d, page %d: POST %s (%d coordinates)',
                batch,
                batches,
                page,
                URL,
                len(pending),
                divider=True,
            )
            for c in pending:
                progress('📦  %s %s@%s', c.ecosystem, c.name, c.version)
            try:
                rows = _page(queries)
            except (ValueError, OSError, HTTPException, RecursionError) as exc:
                reason = f'HTTP {exc.code}' if isinstance(exc, HTTPError) else type(exc).__name__
                errors.update((c, f'❌  OSV lookup failed ({reason}).') for c in pending)
                progress('❌  OSV batch %d/%d, page %d failed: %s', batch, batches, page, reason)
                break
            following = {}
            matches = invalid = 0
            for c, row in zip(pending, rows):
                try:
                    ids, token, error = _row(row)
                    records[c].update(ids)
                    matches += len(ids)
                    for advisory in ids:
                        progress(
                            '%s  %s %s@%s: %s',
                            '🚨' if advisory.startswith('MAL-') else '⚠️',
                            c.ecosystem,
                            c.name,
                            c.version,
                            advisory,
                        )
                    if token:
                        if token in seen[c]:
                            raise ValueError('❌  OSV returned a repeated page token.')
                        seen[c].add(token)
                        following[c] = token
                    if error:
                        raise ValueError(error)
                except ValueError as exc:
                    errors[c] = str(exc)
                    invalid += 1
                    progress('%s — %s %s@%s', exc, c.ecosystem, c.name, c.version)
            progress(
                '📥  OSV batch %d/%d, page %d: results=%d, advisory matches=%d, invalid=%d, paginated=%d',
                batch,
                batches,
                page,
                len(rows),
                matches,
                invalid,
                len(following),
            )
            pending = following
    return records, errors

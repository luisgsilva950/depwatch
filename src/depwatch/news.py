"""Daily public GitHub Advisory Database digest shared by the CLI and menu."""

import json
import re
from datetime import datetime, time, timedelta, timezone
from http.client import HTTPException
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from .display_time import display_date, local_timestamp
from .progress import safe_text

API = 'https://api.github.com/advisories'


def day_bounds(day, zone=None):
    def midnight(d):
        return datetime.combine(d, time.min, tzinfo=zone).astimezone(timezone.utc)

    return midnight(day), midnight(day + timedelta(days=1))


def pages(kind, start, end):
    span = '..'.join(t.strftime('%Y-%m-%dT%H:%M:%SZ') for t in (start, end))
    url = API + '?' + urlencode({'type': kind, 'published': span, 'per_page': 100})
    seen = set()
    while url:
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc, parts.path) != ('https', 'api.github.com', '/advisories'):
            raise ValueError('Unexpected pagination URL')
        if url in seen:
            raise ValueError('Repeated pagination URL')
        seen.add(url)
        with urlopen(
            Request(url, headers={'Accept': 'application/vnd.github+json'}), timeout=15
        ) as r:
            rows = json.load(r)
            if not isinstance(rows, list):
                raise ValueError('Invalid feed page')
            yield from rows
            link = re.search(r'<([^>]+)>;\s*rel="next"', r.headers.get('Link', ''))
            url = link[1] if link else None


def digest(day=None, zone=None, fetch=None):
    day = day or datetime.now(zone).date()
    start, end = day_bounds(day, zone)
    entries = []
    failed = []
    for kind in ('reviewed', 'malware'):
        try:
            for row in (fetch or pages)(kind, start, end):
                when = datetime.fromisoformat(row['published_at'].replace('Z', '+00:00'))
                if not start <= when < end or row.get('withdrawn_at'):
                    continue
                aliases = {row['ghsa_id'], *(i['value'] for i in row['identifiers'])}
                packages = sorted(
                    {
                        f'{v["package"]["name"]} ({v["package"]["ecosystem"]})'
                        for v in row['vulnerabilities']
                        if v.get('package')
                    }
                )
                entry = '\n'.join(
                    (
                        safe_text(row['summary']),
                        '📦  ' + safe_text(', '.join(packages) or 'Package unspecified'),
                        f'🕒  {local_timestamp(when, zone)} · Severity: {safe_text(row.get("severity") or "Unknown")}',
                        f'🔗  {safe_text(row["ghsa_id"])} · {safe_text(row["html_url"])}',
                    )
                )
                entries.append((when, row['ghsa_id'], kind, aliases, entry))
        except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError):
            failed.append(kind)
    # Merge explicit aliases even when a later row connects two prior groups.
    groups = []
    for record in sorted(entries, key=lambda e: (e[0], e[1]), reverse=True):
        shared = [g for g in groups if g[0] & record[3]]
        aliases = record[3].copy()
        members = [record]
        for group in shared:
            aliases.update(group[0])
            members.extend(group[1])
            groups.remove(group)
        groups.append((aliases, members))
    lines = [
        f'📰  Daily security news · {day:%A}, {display_date(day)}',
        'GitHub Advisory Database · reviewed advisories and malware · all feed ecosystems',
        '⚠️  Partial or unavailable: ' + ', '.join(failed) if failed else '✅  Coverage complete',
    ]
    if not failed:
        lines.append(
            f'🕒  Last successful refresh: {local_timestamp(datetime.now(timezone.utc), zone)}'
        )
    for kind, label in [('reviewed', '🛡️  Vulnerabilities'), ('malware', '🚨  Malicious packages')]:
        items = []
        for _, members in groups:
            category = 'malware' if any(m[2] == 'malware' for m in members) else 'reviewed'
            if kind == category:
                items.append(max(members, key=lambda m: (m[0], m[1])))
        lines.extend(('', f'{label} ({len(items)})'))
        lines.append(
            '\n\n'.join(m[4] for m in sorted(items, key=lambda m: (m[0], m[1]), reverse=True))
            or ('No entries retrieved.' if failed else 'None published.')
        )
    return '\n'.join(lines), not failed

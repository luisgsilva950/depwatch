"""Daily public GitHub Advisory Database digest shared by the CLI and menu."""

import json
import re
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from http.client import HTTPException
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from .display_time import display_date, local_timestamp
from .downloads import monthly_downloads
from .progress import safe_text

API = 'https://api.github.com/advisories'
HIGHLIGHT_THRESHOLD = 1_000_000


def _packages(row):
    packages = set()
    for vulnerability in row.get('vulnerabilities') or ():
        package = vulnerability.get('package') if isinstance(vulnerability, dict) else None
        package = package if isinstance(package, dict) else {}
        eco, name = package.get('ecosystem'), package.get('name')
        packages.add(
            (
                eco if isinstance(eco, str) and eco.strip() else None,
                name if isinstance(name, str) and name.strip() else None,
            )
        )
    return packages or {(None, None)}


@dataclass(frozen=True)
class NewsDigest:
    complete: bool
    other_count: int
    header: str
    highlights: str
    other: str

    def render(self, *, show_all=False) -> str:
        parts = [self.header, self.highlights]
        if show_all:
            parts.append(self.other)
        else:
            parts.append(f'Other advisories ({self.other_count})')
        return '\n\n'.join(parts)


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
                details = (
                    safe_text(row['summary']),
                    safe_text(row.get('severity') or 'Unknown'),
                    safe_text(row['html_url']),
                )
                entries.append((when, row['ghsa_id'], kind, aliases, details, _packages(row)))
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
    keys = {key for entry in entries for key in entry[5] if all(key)}
    counts = monthly_downloads(keys) if keys else {}
    popular = {key for key, count in counts.items() if count > HIGHLIGHT_THRESHOLD}
    lines = [
        f'📰  Daily security news · {day:%A}, {display_date(day)}',
        'GitHub Advisory Database · reviewed advisories and malware · all feed ecosystems',
        f'Highlights: more than {HIGHLIGHT_THRESHOLD:,} downloads for one affected package in the last 30 days.',
        '⚠️  Partial or unavailable: ' + ', '.join(failed) if failed else '✅  Coverage complete',
    ]
    if not failed:
        lines.append(
            f'🕒  Last successful refresh: {local_timestamp(datetime.now(timezone.utc), zone)}'
        )
    buckets = {True: {'reviewed': [], 'malware': []}, False: {'reviewed': [], 'malware': []}}
    for _, members in groups:
        representative = max(members, key=lambda m: (not popular.isdisjoint(m[5]), m[0], m[1]))
        when, ident, _, _, (summary, severity, url), _ = representative
        packages = {key for member in members for key in member[5]}
        names = []
        for eco, name in packages:
            count = counts.get((eco, name))
            label = f'{name} ({eco or "Unknown"})' if name else 'Package unspecified'
            metric = 'downloads unavailable' if count is None else f'{count:,} downloads in 30 days'
            names.append(f'{safe_text(label)} · {metric}')
        text = '\n'.join(
            (
                summary,
                '📦  ' + '; '.join(sorted(names)),
                f'🕒  {local_timestamp(when, zone)} · Severity: {severity}',
                f'🔗  {safe_text(ident)} · {url}',
            )
        )
        category = 'malware' if any(member[2] == 'malware' for member in members) else 'reviewed'
        buckets[not popular.isdisjoint(packages)][category].append((when, ident, text))

    def section(title, categories):
        count = sum(map(len, categories.values()))
        parts = [f'{title} ({count})']
        for kind, label in [
            ('reviewed', '🛡️  Vulnerabilities'),
            ('malware', '🚨  Malicious packages'),
        ]:
            items = categories[kind]
            if items:
                items.sort(key=lambda m: (m[0], m[1]), reverse=True)
                parts.extend((f'{label} ({len(items)})', '\n\n'.join(item[2] for item in items)))
        if not count:
            if failed:
                parts.append('No matching entries retrieved; coverage is incomplete.')
            elif not groups:
                parts.append('None published.')
            else:
                parts.append('No matching advisories.')
        return '\n'.join(parts)

    return NewsDigest(
        not failed,
        sum(map(len, buckets[False].values())),
        '\n'.join(lines),
        section('Highlights', buckets[True]),
        section('Other advisories', buckets[False]),
    )

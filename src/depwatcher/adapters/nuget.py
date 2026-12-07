"""Static NuGet inventory with deliberately exported global-packages evidence."""

import base64
import json
import re
import stat
from collections import Counter
from pathlib import Path

from ..model import Coord, Graph

NAME = 'NuGet (SPDX 2.3 inventory)'
INDEX = 'https://api.nuget.org/v3/index.json'
FLAT = 'https://api.nuget.org/v3-flatcontainer'
PACKAGE_ID = re.compile(r'[a-z0-9]+(?:[._-][a-z0-9]+)*', re.ASCII)
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){2}')
RESERVED = re.compile(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)')
SPDX_ID = re.compile(r'SPDXRef-[a-zA-Z0-9.-]+')


def matches(path: Path) -> bool:
    return path.name.endswith('.spdx.json')


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Ambiguous JSON object: duplicate key.')
        result[key] = value
    return result


def _plain(path, mode_test):
    info = path.lstat()
    return mode_test(info.st_mode) and not (
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _text(path):
    if not _plain(path, stat.S_ISREG):
        raise ValueError('Expected a regular file, not a link or device.')
    return path.read_text(encoding='utf-8')


def _json(path):
    return json.loads(_text(path), object_pairs_hook=_unique_keys)


def _sha512(value):
    if not isinstance(value, str) or len(value) != 88:
        raise ValueError('Expected a base64 SHA512 digest.')
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 64 or base64.b64encode(raw).decode('ascii') != value:
        raise ValueError('Expected a canonical base64 SHA512 digest.')
    return raw


def _records(pkg, key):
    rows = pkg.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f'Missing or malformed {key}.')
    return rows


def _coordinate(pkg, export):
    name, version = pkg.get('name'), pkg.get('versionInfo')
    # These components must already be canonical; never resolve a manifest-supplied path.
    if (
        not isinstance(name, str)
        or len(name) > 100
        or not PACKAGE_ID.fullmatch(name)
        or RESERVED.match(name)
    ):
        raise ValueError('Unsupported NuGet package ID.')
    if (
        not isinstance(version, str)
        or not VERSION.fullmatch(version)
        or any(int(n) > 2147483647 for n in version.split('.'))
    ):
        raise ValueError('Expected a normalized three-component release version.')
    refs = [r for r in _records(pkg, 'externalRefs') if r.get('referenceType') == 'purl']
    if (
        len(refs) != 1
        or refs[0].get('referenceCategory') != 'PACKAGE-MANAGER'
        or refs[0].get('referenceLocator') != f'pkg:nuget/{name}@{version}'
    ):
        raise ValueError('Missing or ambiguous matching NuGet purl.')
    archive = f'{name}.{version}.nupkg'
    if pkg.get('downloadLocation') != f'{FLAT}/{name}/{version}/{archive}':
        raise ValueError('Not the matching public NuGet artifact URL.')
    sums = [
        r.get('checksumValue') for r in _records(pkg, 'checksums') if r.get('algorithm') == 'SHA512'
    ]
    if (
        len(sums) != 1
        or not isinstance(sums[0], str)
        or not re.fullmatch('[a-fA-F0-9]{128}', sums[0])
    ):
        raise ValueError('Expected one package SHA512 checksum.')
    directory = export / name / version
    if not all(_plain(p, stat.S_ISDIR) for p in (export, export / name, directory)):
        raise ValueError('Export directory is not a plain directory.')
    metadata = _json(directory / '.nupkg.metadata')
    if (
        not isinstance(metadata, dict)
        or type(metadata.get('version')) is not int
        or metadata['version'] != 2
        or metadata.get('source') != INDEX
    ):
        raise ValueError('Expected NuGet v2 metadata from the public v3 index.')
    _sha512(metadata.get('contentHash'))  # This hashes unsigned content, not the raw archive.
    if _sha512(_text(directory / (archive + '.sha512')).strip()) != bytes.fromhex(sums[0]):
        raise ValueError('Exported raw archive SHA512 differs from the inventory.')
    return Coord('NuGet', name, version)


def analyze(path, project):
    graph = Graph(project, 'NuGet', path, 'SPDX 2.3 inventory and exported NuGet cache metadata')
    doc = _json(path)
    if (
        not isinstance(doc, dict)
        or doc.get('spdxVersion') != 'SPDX-2.3'
        or doc.get('SPDXID') != 'SPDXRef-DOCUMENT'
    ):
        raise ValueError('Expected an SPDX 2.3 document.')
    packages = doc.get('packages')
    if not isinstance(packages, list) or not packages:
        raise ValueError('Expected an SPDX package inventory.')
    ids = Counter(
        p['SPDXID'] for p in packages if isinstance(p, dict) and isinstance(p.get('SPDXID'), str)
    )
    export = path.with_name(path.name + '.nuget')
    for package in packages:
        key = package.get('SPDXID') if isinstance(package, dict) else None
        if (
            not isinstance(key, str)
            or not SPDX_ID.fullmatch(key)
            or ids[key] != 1
            or key == doc['SPDXID']
        ):
            graph.skip('Missing, invalid or ambiguous package SPDXID.', file=project)
            continue
        label = package.get('name')
        if not isinstance(label, str) or not label:
            label = key
        try:
            coord = _coordinate(package, export)
        except OSError:
            graph.skip(
                'Missing or unreadable exported NuGet evidence.', package=label, file=project
            )
            coord = None
        except (ValueError, RecursionError) as exc:
            graph.skip(str(exc), package=label, file=project)
            coord = None
        graph.node(key, label, coord)
    relationships = doc.get('relationships', [])
    if not isinstance(relationships, list):
        graph.error('Malformed SPDX relationships.')
        return graph
    for row in relationships:
        if isinstance(row, dict):
            source, target, kind = (
                row.get(k) for k in ('spdxElementId', 'relatedSpdxElement', 'relationshipType')
            )
            if (
                isinstance(source, str)
                and isinstance(target, str)
                and target
                and target in graph.nodes
            ):
                if kind == 'DESCRIBES' and source == doc['SPDXID']:
                    graph.edge('', target)
                    continue
                if kind == 'DEPENDS_ON' and source and source in graph.nodes:
                    graph.edge(source, target)
                    continue
        graph.skip('Unsupported or unresolved SPDX relationship.', file=project)
    return graph

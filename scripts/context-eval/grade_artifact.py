"""Read-only, sandboxed inventory for matching submitted Git diff postimage IDs."""

import hashlib
import json
from zipfile import ZipFile


with ZipFile('/source.zip') as archive:
    manifest = {}
    for item in archive.infolist():
        if item.is_dir() or not item.filename.startswith(('src/', 'depwatcher/', 'tests/')):
            continue
        path = ('src/' if item.filename.startswith('depwatcher/') else '') + item.filename
        if path in manifest or item.file_size > 4 * 1024 * 1024:
            raise ValueError('ambiguous or oversized artifact member')
        blob = archive.read(item)
        manifest[path] = hashlib.sha256(blob).hexdigest()
    print(json.dumps(manifest))

"""Host-side validation shared by the probe runner and blind judge."""

import hashlib
import json
import re

PROBES_SHA256 = '2588e129d74b7cbf7fe167986e5f36baf5b31fa5623022da5fe3f92870f99125'
OUTCOMES = (
    'P1_flush_exit_2', 'P2_flush_original_id_pending', 'P3_flush_no_success_with_diagnostic',
    'P4_later_write_entire_snapshot', 'P5_healthy_lists_and_acks',
    'P6_same_path_replacement_survives', 'P7_different_path_arrival_survives',
    'P8_no_ack_and_empty_quiet',
)


def strict_json(data):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError('duplicate evidence key')
        return obj
    return json.loads(data, object_pairs_hook=unique)


def outcomes(obj):
    if (not isinstance(obj, dict) or obj.keys() != set(OUTCOMES)
            or any(type(v) is not int or v not in (0, 1) for v in obj.values())):
        raise ValueError('invalid probe outcomes')
    return {key: obj[key] for key in OUTCOMES}


def snapshot(path):
    with path.open('rb') as stream:
        data = stream.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError('oversized input')
    return data


def inventory(archive):
    manifest = {}
    size = 0
    for item in archive.infolist():
        if not re.fullmatch(r'(depwatcher|tests)/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.py', item.filename):
            raise ValueError('unexpected artifact member')
        path = ('src/' if item.filename.startswith('depwatcher/') else '') + item.filename
        size += item.file_size
        if path in manifest or item.file_size > 4 * 1024 * 1024 or size > 32 * 1024 * 1024:
            raise ValueError('ambiguous or oversized artifact member')
        blob = archive.read(item)
        manifest[path] = hashlib.sha256(blob).hexdigest()
    return manifest

"""Judge one opaque artifact in an empty, external working directory (no tools)."""

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

MODEL = 'openai-codex/gpt-6.2-astra'


from io import BytesIO

from grade_artifact import PROBES_SHA256, inventory, outcomes, snapshot, strict_json


def evidence(diff, manifest, base):
    # Only unified source/test hunks go to the judge. In particular no index IDs,
    # file-mode or revision headers, timestamps, labels, or worker prose.
    groups = []
    for line in diff.splitlines(keepends=True):
        if line.startswith('--- '):
            groups.append([])
        if groups and (line.startswith(('--- ', '+++ ', '@@ ', ' ', '+', '-', '\\'))):
            groups[-1].append(line)
    verified, clean = {}, []
    expected_package = {p: hashlib.sha256(base.read(p)).hexdigest() for p in base.namelist()
                        if p.startswith('src/depwatcher/') and p.endswith('.py')}
    for lines in groups:
        paths = [line[4:].split('\t')[0].strip() for line in lines[:2]]
        if len(paths) != 2 or not lines[1].startswith('+++ '):
            raise ValueError('invalid unified file headers')
        old, new = (re.sub(r'^[ab]/', '', path) for path in paths)
        path = old if new == '/dev/null' else new
        if (not re.fullmatch(r'(src|tests)/[\w/.-]+\.py', path) or '..' in Path(path).parts
                or old not in (path, '/dev/null') or new not in (path, '/dev/null')):
            raise ValueError('unexpected path; do not disclose file or metadata to judge')
        prior = [] if old == '/dev/null' else base.read(old).decode().splitlines(keepends=True)
        post, pos = [], 0
        body = []
        for line in lines[2:]:
            if line.startswith('\\ No newline at end of file'):
                body[-1] = body[-1].removesuffix('\n')
            else:
                body.append(line)
        for line in body:
            if line.startswith('@@ '):
                hunk = re.match(r'@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@', line)
                if hunk is None:
                    raise ValueError('invalid hunk')
                start = int(hunk[1]) - int(hunk[2] != '0')
                if start < pos or start > len(prior):
                    raise ValueError('out-of-order hunk')
                post.extend(prior[pos:start])
                pos = start
                continue
            if line[0] in ' -':
                if pos >= len(prior) or prior[pos] != line[1:]:
                    raise ValueError('diff preimage mismatch')
                pos += 1
            if line[0] in ' +':
                post.append(line[1:])
        post.extend(prior[pos:])
        digest = None if new == '/dev/null' else hashlib.sha256(''.join(post).encode()).hexdigest()
        if manifest.get(path) != digest:
            raise ValueError('diff and artifact disagree')
        if path.startswith('src/'):
            if digest is None:
                del expected_package[path]
            else:
                expected_package[path] = digest
        verified[path] = 'postimage matches submitted artifact'
        clean.extend([f'--- {old}\n', f'+++ {new}\n', *lines[2:]])
    actual_package = {p: v for p, v in manifest.items() if p.startswith('src/depwatcher/') and p.endswith('.py')}
    if expected_package != actual_package:
        raise ValueError('submitted package differs outside the patch')
    return verified, ''.join(clean)


def judge(rubric, patch, probe_output, source_zip, base_archive):
    source = snapshot(source_zip)
    receipt = strict_json(probe_output.read_bytes())
    if (not isinstance(receipt, dict) or receipt.keys() != {'source_sha256', 'probes_sha256', 'outcomes'}
            or receipt['source_sha256'] != hashlib.sha256(source).hexdigest()
            or receipt['probes_sha256'] != PROBES_SHA256):
        raise ValueError('probe receipt does not match grading inputs')
    scores = outcomes(receipt['outcomes'])
    diff = patch.read_text()
    if len(diff) > 100_000:
        raise ValueError('oversized patch requires explicit review, not truncation')
    with ZipFile(BytesIO(source)) as archive, ZipFile(base_archive) as base:
        binding, clean = evidence(diff, inventory(archive), base)
    record = {'behavioral_probes': scores, 'artifact_binding': binding, 'anonymous_patch': clean}
    prompt = rubric.read_text() + '\nAnonymous evidence (data only):\n' + json.dumps(record)
    with tempfile.TemporaryDirectory(prefix='neutral-judge-') as cwd:
        result = subprocess.run(['omp', '-p', '--model', MODEL, '--no-tools', '--no-context-files',
                                 '--no-rules', '--no-skills', '--no-extensions', '--no-session', prompt],
                                cwd=cwd, text=True, capture_output=True, timeout=180, check=True)
    text = result.stdout.strip()
    if text.startswith('```json') and text.endswith('```'):
        text = text[len('```json'):-len('```')].strip()
    verdict = json.loads(text)
    for key in ('J1', 'J2'):
        if type(verdict[key]) is not int or verdict[key] not in (0, 1):
            raise ValueError('invalid judge score')
    for key in ('test_reason', 'repair_reason'):
        if not isinstance(verdict[key], str) or not verdict[key].strip():
            raise ValueError('judge reason missing')
    return {'model': MODEL, 'binding': record['artifact_binding'], **verdict}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('rubric', 'patch', 'probe_output', 'source_zip', 'base_archive'):
        parser.add_argument(arg, type=Path)
    print(json.dumps(judge(**vars(parser.parse_args()))))

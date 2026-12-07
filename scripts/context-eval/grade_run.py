"""Run pre-registered probes; never import or extract candidate files on the host."""

import argparse
import hashlib
import json
import os
import selectors
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from grade_artifact import PROBES_SHA256, outcomes, snapshot, strict_json

IMAGE = 'python@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67'


def probe(source_zip, probes):
    name = f'alert-probe-{uuid.uuid4().hex}'
    args = ['docker', 'run', '--rm', '--name', name, '--pull', 'never', '--network', 'none',
            '--read-only', '--user', '65534:65534', '--cap-drop', 'ALL', '--security-opt',
            'no-new-privileges', '--pids-limit', '32', '--memory', '192m', '--memory-swap',
            '192m', '--cpus', '1', '--ulimit', 'nofile=64:64', '--ulimit', 'fsize=16777216',
            '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777', '--workdir', '/tmp',
            '--mount', f'type=bind,source={source_zip.resolve()},target=/source.zip,readonly',
            '--mount', f'type=bind,source={probes.resolve()},target=/probes.py,readonly',
            IMAGE, 'timeout', '-k', '2', '12', 'python', '-IB', '-c',
            "import runpy,sys; sys.path.append('/source.zip'); "
            "runpy.run_path('/probes.py',run_name='__main__')"]
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                deadline = time.monotonic() + 25
                data = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while selector.select(deadline - time.monotonic()):
                        chunk = os.read(proc.stdout.fileno(), 4097 - len(data))
                        if not chunk:
                            break
                        data.extend(chunk)
                        if len(data) > 4096:
                            raise ValueError('oversized probe output')
                    else:
                        raise TimeoutError('probe output timed out')
                if proc.wait(timeout=max(0, deadline - time.monotonic())):
                    raise ValueError('probe container failed')
                return data
            finally:
                if proc.poll() is None:
                    proc.kill()
    except (TimeoutError, subprocess.TimeoutExpired, ValueError):
        subprocess.run(['docker', 'rm', '-f', name], timeout=5, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise


def run(source_zip, probes):
    source, script = snapshot(source_zip), snapshot(probes)
    if hashlib.sha256(script).hexdigest() != PROBES_SHA256:
        raise ValueError('unexpected probe source')
    with tempfile.TemporaryDirectory(prefix='probe-input-') as directory:
        source_path, probe_path = (Path(directory) / n for n in ('source.zip', 'probes.py'))
        for path, data in ((source_path, source), (probe_path, script)):
            path.write_bytes(data)
            path.chmod(0o444)
        result = outcomes(strict_json(probe(source_path, probe_path)))
    return {'source_sha256': hashlib.sha256(source).hexdigest(),
            'probes_sha256': PROBES_SHA256, 'outcomes': result}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_zip', type=Path)
    parser.add_argument('--probes', type=Path, default=Path(__file__).with_name('grade_probes.py'))
    args = parser.parse_args()
    print(json.dumps(run(args.source_zip, args.probes)))

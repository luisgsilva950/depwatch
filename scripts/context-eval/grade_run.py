"""Run pre-registered probes; never import or extract candidate files on the host."""

import argparse
import subprocess
import uuid
from pathlib import Path

IMAGE = 'python@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67'


def run(source_zip, probes):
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
        subprocess.run(args, check=True, timeout=25, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        subprocess.run(['docker', 'rm', '-f', name], timeout=5, check=False)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_zip', type=Path)
    parser.add_argument('--probes', type=Path, default=Path(__file__).with_name('grade_probes.py'))
    args = parser.parse_args()
    run(args.source_zip, args.probes)

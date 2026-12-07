"""Run inside the isolated grader only. The read-only input ZIP contains src/depwatcher."""

import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, '/source.zip/src')
from depwatcher.alerts import AlertStore, display_alerts


class Sink(io.StringIO):
    def __init__(self, *, flush_notice=None, fail_write_marker=None):
        super().__init__()
        self.flush_notice = flush_notice
        self.fail_write_marker = fail_write_marker
        self.triggered = False

    def write(self, text):
        if self.fail_write_marker and self.fail_write_marker in text:
            super().write(text.split(self.fail_write_marker, 1)[0])
            self.triggered = True
            raise OSError('controlled write failure')
        return super().write(text)

    def flush(self):
        if self.flush_notice and not self.triggered and 'Known malware:' in self.getvalue():
            self.triggered = True
            self.flush_notice()
        super().flush()


def deliver(sink, **options):
    err = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(err):
        code = display_alerts(**options)
    return code, sink.getvalue(), err.getvalue()


def ids():
    return {n['id'] for n in AlertStore().pending()}


def failed_flush(root, point):
    AlertStore().record(root / 'first', 2, True)
    before = ids()

    def fail():
        raise OSError('controlled flush failure')

    sink = Sink(flush_notice=fail)
    code, out, err = deliver(sink, acknowledge=True)
    if point == 1:
        return sink.triggered and code == 2
    if point == 2:
        return sink.triggered and len(before) == 1 and ids() == before
    return sink.triggered and 'acknowledged' not in out.lower() and bool(err.strip())


def later_write(root):
    store = AlertStore()
    store.record(root / 'first-row', 1, True)
    store.record(root / 'second-row', 2, False)
    snapshot = store.pending()
    first, later = (n['path'] for n in snapshot)
    sink = Sink(fail_write_marker=later)
    code, out, err = deliver(sink, acknowledge=True)
    return (sink.triggered and first in out and code == 2 and bool(err.strip())
            and 'acknowledged' not in out.lower() and ids() == {n['id'] for n in snapshot})


def healthy(root):
    for i in (1, 2):
        AlertStore().record(root / f'healthy-{i}', i, i == 1)
    code, out, err = deliver(Sink(), acknowledge=True)
    return (code == 0 and not err and 'acknowledged' in out.lower() and not ids()
            and all(str(root / f'healthy-{i}') in out for i in (1, 2))
            and 'scan complete' in out and 'scan incomplete' in out)


def arrival(root, same_path):
    original = root / 'original'
    incoming = original if same_path else root / 'new-project'
    AlertStore().record(original, 1, True)
    initial = ids()
    new_ids = set()

    def insert():
        AlertStore().record(incoming, 7, False)
        new_ids.update(ids() - initial)

    sink = Sink(flush_notice=insert)
    code, out, err = deliver(sink, acknowledge=True)
    return (sink.triggered and code == 0 and not err and str(original) in out
            and len(new_ids) == 1 and ids() == new_ids)


def no_ack(root):
    parent = AlertStore().path.parent
    if deliver(Sink(), quiet=True) != (0, '', '') or parent.exists():
        return False
    path = root / 'review-later'
    AlertStore().record(path, 3, False)
    before = ids()
    code, out, err = deliver(Sink())
    return (code == 0 and not err and len(before) == 1 and ids() == before
            and str(path) in out and 'Known malware: 3' in out and 'scan incomplete' in out
            and 'depwatcher alerts --ack' in out and 'acknowledged' not in out.lower())


PROBES = {
    'P1_flush_exit_2': lambda root: failed_flush(root, 1),
    'P2_flush_original_id_pending': lambda root: failed_flush(root, 2),
    'P3_flush_no_success_with_diagnostic': lambda root: failed_flush(root, 3),
    'P4_later_write_entire_snapshot': later_write,
    'P5_healthy_lists_and_acks': healthy,
    'P6_same_path_replacement_survives': lambda root: arrival(root, True),
    'P7_different_path_arrival_survives': lambda root: arrival(root, False),
    'P8_no_ack_and_empty_quiet': no_ack,
}

if __name__ == '__main__':
    result = {}
    for name, probe in PROBES.items():
        with tempfile.TemporaryDirectory() as tmp:
            os.environ['XDG_STATE_HOME'] = tmp
            try:
                result[name] = int(bool(probe(Path(tmp))))
            except Exception as exc:
                result[name] = 0
                print(f'{name}: {type(exc).__name__}', file=sys.stderr)
    print(json.dumps(result))

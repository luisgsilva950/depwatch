"""Line-oriented progress for an active CLI scan; library calls stay silent."""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import TextIO

_stream: ContextVar[TextIO | None] = ContextVar('depwatcher_progress', default=None)
_DIVIDER = '\n--------\n\n'


@contextmanager
def progress_to(stream: TextIO):
    token = _stream.set(stream)
    try:
        yield
    finally:
        _stream.reset(token)


def safe_text(value):
    text = str(value)
    if text.isprintable():
        return text
    return ''.join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)


def progress(template: str, *args, divider: bool = False):
    stream = _stream.get()
    if stream is not None:
        print(
            _DIVIDER if divider else '', safe_text(template % args), sep='', file=stream, flush=True
        )

"""AppKit drawing and accessible descriptions of recorded scheduled scans."""

import AppKit as A
import objc
from Foundation import NSMakePoint, NSMakeRect, NSString

from .display_time import local_timestamp


def run_detail(run):
    count = run['malware']
    if count is None:
        result = 'Failed · no result'
    elif run['code'] == 2:
        result = f'Incomplete · at least {count} malware'
    else:
        result = f'Complete · {count} malware'
    return f'{local_timestamp(run["finished_at"])} · {result}'


def _text(text, x, y, size, color):
    NSString.stringWithString_(text).drawAtPoint_withAttributes_(
        NSMakePoint(x, y),
        {
            A.NSFontAttributeName: A.NSFont.systemFontOfSize_(size),
            A.NSForegroundColorAttributeName: color,
        },
    )


def _line(points, color):
    path = A.NSBezierPath.bezierPath()
    path.moveToPoint_(points[0])
    for point in points[1:]:
        path.lineToPoint_(point)
    path.setLineWidth_(1.5)
    color.setStroke()
    path.stroke()


class MalwareHistoryChart(A.NSView):
    @objc.python_method
    def show(self, runs):
        self.runs = runs
        title = f'Malware per run for this target · {len(runs)} recorded · oldest first'
        self.setAccessibilityElement_(True)
        self.setAccessibilityRole_(A.NSAccessibilityImageRole)
        self.setAccessibilityLabel_(title + '. See Run details for individual results.')
        self.setNeedsDisplay_(True)

    def drawRect_(self, rect):
        runs = self.runs
        ink = A.NSColor.labelColor()
        muted = A.NSColor.secondaryLabelColor()
        _text('Malware per run · this target', 16, 84, 13, ink)
        if not runs:
            _text('No scheduled scans recorded for this target.', 16, 44, 12, muted)
            return
        width = self.bounds().size.width
        _text(f'{len(runs)} shown · oldest first', width - 147, 85, 11, muted)
        ceiling = max((r['malware'] or 0 for r in runs), default=0) or 1
        _text(str(ceiling), 16, 65, 10, muted)
        _text('0', 16, 19, 10, muted)
        left = max(38, 20 + len(str(ceiling)) * 7)
        right = width - 16
        base = 25
        _line([(left, base), (right, base)], A.NSColor.separatorColor())
        step = (right - left) / len(runs)
        bar_width = min(15, step * 0.7)
        for index, run in enumerate(runs):
            x = left + (index + 0.5) * step
            count = run['malware']
            if count is None:
                _line([(x - 2, base), (x + 2, base + 5)], ink)
                _line([(x + 2, base), (x - 2, base + 5)], ink)
                continue
            partial = run['code'] == 2
            color = A.NSColor.systemOrangeColor() if partial else A.NSColor.systemRedColor()
            height = max(2, 46 * count / ceiling) if count else 0
            if height:
                color.setFill()
                A.NSRectFill(NSMakeRect(x - bar_width / 2, base, bar_width, height))
            if partial:
                # A chevron marks every lower bound, including incomplete zero.
                y = base + height + 1
                _line([(x - 2, y), (x, y + 3), (x + 2, y)], ink)
            elif not count:
                _line([(x - bar_width / 2, base), (x + bar_width / 2, base)], ink)
        _text('—  Clean zero       ⌃  Incomplete (lower bound)       ×  Failed', 16, 4, 11, ink)

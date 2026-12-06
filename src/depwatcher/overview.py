"""Expanded read-only view of the menu's local schedule and alerts."""

from pathlib import Path

import AppKit as A
from Foundation import NSMakeRect

from .chart import MalwareHistoryChart, run_detail
from .progress import safe_text
from .reader_window import ReaderWindow


class ScanOverview(ReaderWindow):
    def __init__(self, target, icon):
        super().__init__('DepWatcher · Scan overview', target, 'refreshOverview:')
        content = self.window.contentView()
        scroll = self.text.enclosingScrollView()
        scroll.setFrame_(NSMakeRect(16, 16, 648, 255))
        top = A.NSViewMinYMargin
        width = A.NSViewWidthSizable
        shield = A.NSImageView.alloc().initWithFrame_(NSMakeRect(20, 437, 40, 40))
        shield.setImage_(icon)
        shield.setAutoresizingMask_(top)
        content.addSubview_(shield)
        self.target = A.NSTextField.labelWithString_('')
        self.target.setFont_(A.NSFont.boldSystemFontOfSize_(21))
        self.target.setFrame_(NSMakeRect(72, 450, 486, 29))
        self.target.setLineBreakMode_(A.NSLineBreakByTruncatingTail)
        self.target.setAutoresizingMask_(top | width)
        content.addSubview_(self.target)
        self.verdict = A.NSTextField.labelWithString_('')
        self.verdict.setFrame_(NSMakeRect(72, 428, 590, 22))
        self.verdict.setAutoresizingMask_(top | width)
        content.addSubview_(self.verdict)
        self.chart = MalwareHistoryChart.alloc().initWithFrame_(NSMakeRect(16, 289, 648, 112))
        self.chart.setAutoresizingMask_(top | width)
        self.chart.show([])
        content.addSubview_(self.chart)

    def update(self, state, verdict, notices):
        config = (state or {}).get('config')
        history = (state or {}).get('history', [])
        path = Path(config['path']) if config else None
        self.target.setStringValue_(safe_text(path.name or path) if path else 'Scan overview')
        self.verdict.setStringValue_(verdict)
        self.chart.show(history[-50:])
        if state is None:
            self.text.setString_(verdict)
            return
        if config:
            enabled = 'Enabled' if state['enabled'] else 'Disabled'
            loaded = 'loaded' if state['loaded'] else 'unloaded'
            interval = config['interval']
            cadence = f'{interval // 60} min' if interval % 60 == 0 else f'{interval} seconds'
            schedule = f'{enabled} · every {cadence} · agent {loaded}'
        else:
            schedule = 'Choose a project from the shield menu to configure scheduled scans.'
        alerts = 'Unavailable' if notices is None else f'Targets pending review: {len(notices)}'
        details = [
            'Schedule',
            schedule,
            *([safe_text(path)] if path else []),
            '',
            'Malware alerts',
            alerts,
        ]
        for notice in notices or []:
            count = (
                str(notice['malware']) if notice['complete'] else f'at least {notice["malware"]}'
            )
            details.append(f'{safe_text(notice["path"])} · {count} malware')
        details.extend(('', 'Run history · newest first'))
        details.extend(run_detail(run) for run in reversed(history))
        if not history:
            details.append('No scheduled runs recorded for this target.')
        self.text.setString_('\n'.join(details))
        storage = self.text.textStorage()
        storage.addAttribute_value_range_(
            A.NSFontAttributeName, A.NSFont.systemFontOfSize_(14), (0, storage.length())
        )
        for heading in ('Schedule', 'Malware alerts', 'Run history · newest first'):
            span = storage.mutableString().rangeOfString_(heading)
            storage.addAttribute_value_range_(
                A.NSFontAttributeName, A.NSFont.boldSystemFontOfSize_(14), span
            )

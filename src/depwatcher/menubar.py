"""Native macOS menu for the per-user depwatcher schedule."""

from datetime import datetime
from functools import partial
from importlib.resources import files
from pathlib import Path
from subprocess import SubprocessError
from threading import Thread

import AppKit as A
import objc
from Foundation import NSURL, NSMakeRect, NSObject, NSRunLoopCommonModes, NSTimer

from . import news
from .alerts import AlertStore
from .chart import MalwareHistoryChart, run_detail
from .display_time import local_timestamp
from .menu_settings import edit_settings, save_settings
from .overview import ScanOverview
from .progress import safe_text
from .reader_window import NewsWindow
from .scheduler import Schedule

_ERRORS = (ValueError, OSError, RuntimeError, SubprocessError)


def _shield_icon(size):
    data = files('depwatcher').joinpath('depwatch.svg').read_bytes()
    image = A.NSImage.alloc().initWithData_(data)
    if image is None:
        raise RuntimeError('Cannot load the DepWatcher icon.')
    image.setSize_((size, size))
    image.setTemplate_(True)
    return image


def _message(title, text):
    A.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_(title)
    alert.setInformativeText_(safe_text(text))
    alert.addButtonWithTitle_('OK')
    alert.runModal()


def _review_alerts(notices):
    A.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
    alert = A.NSAlert.alloc().init()
    alert.setIcon_(_shield_icon(64))
    alert.setMessageText_('Pending malware alerts')
    alert.setInformativeText_('Mark these alerts as reviewed to clear them from the menu bar.')
    alert.addButtonWithTitle_('Close')
    alert.addButtonWithTitle_('Mark reviewed').setKeyEquivalent_('')
    scroll = A.NSScrollView.alloc().initWithFrame_(NSMakeRect(0, 0, 390, 140))
    scroll.setHasVerticalScroller_(True)
    scroll.setBorderType_(A.NSBezelBorder)
    text = A.NSTextView.alloc().initWithFrame_(scroll.contentView().bounds())
    text.setEditable_(False)
    text.setAutoresizingMask_(A.NSViewWidthSizable)
    text.textContainer().setWidthTracksTextView_(True)
    text.setAccessibilityLabel_('Targets with pending malware alerts')
    text.setString_(
        '\n\n'.join(
            f'{safe_text(n["path"])}\n'
            f'{"" if n["complete"] else "At least "}{n["malware"]} malware '
            f'· {local_timestamp(n["finished_at"])}'
            for n in notices
        )
    )
    scroll.setDocumentView_(text)
    alert.setAccessoryView_(scroll)
    return alert.runModal() == A.NSAlertSecondButtonReturn


def _latest(last, history):
    if not last:
        return 'No scans yet'
    run = history[-1] if history and history[-1]['finished_at'] == last['finished_at'] else None
    prefix = 'Last scan' if run else 'Latest across targets'
    when = local_timestamp(last['finished_at'])
    count = run['malware'] if run else None
    verdict = {
        0: 'no known malware',
        1: f'{count} malware detected' if count is not None else 'known malware found',
        2: 'incomplete' if not count else f'incomplete · at least {count} malware',
    }.get(last['code'], 'failed · no result')
    return f'{prefix}: {when} · {verdict}'


class StatusMenu(NSObject, protocols=[objc.protocolNamed('NSMenuDelegate')]):
    @objc.python_method
    def install(self, schedule, alerts=None):
        self.schedule = schedule
        self.alerts = alerts if alerts is not None else AlertStore()
        self.displayed_notices = []
        self.history_limit = 10
        self.visible_runs = None
        self.snapshot = None
        self.error = None
        self.working = None
        self.worker = None
        self.closing = False

        self.bar = A.NSStatusBar.systemStatusBar()
        self.item = self.bar.statusItemWithLength_(A.NSVariableStatusItemLength)
        button = self.item.button()
        button.setImage_(_shield_icon(18))
        button.setImagePosition_(A.NSImageLeft)
        button.setAccessibilityLabel_('DepWatcher')
        button.setToolTip_('DepWatcher · Dependency scan schedule')
        self.menu = A.NSMenu.alloc().initWithTitle_('DepWatcher')
        self.menu.setAutoenablesItems_(False)
        self.menu.setDelegate_(self)

        self.header = A.NSView.alloc().initWithFrame_(NSMakeRect(0, 0, 360, 48))
        self.target_label = A.NSTextField.labelWithString_('DepWatcher')
        self.target_label.setFont_(A.NSFont.boldSystemFontOfSize_(14))
        self.target_label.setLineBreakMode_(A.NSLineBreakByTruncatingTail)
        self.verdict_label = A.NSTextField.wrappingLabelWithString_('Reading schedule…')
        self.header.addSubview_(self.target_label)
        self.header.addSubview_(self.verdict_label)
        self.add_item('Scan summary').setView_(self.header)
        self.notice_row = self.add_item('Review pending alerts…', 'reviewNotices:')
        self.chart = MalwareHistoryChart.alloc().initWithFrame_(NSMakeRect(0, 0, 340, 106))
        self.chart_row = self.add_item('Malware per run')
        self.chart_row.setView_(self.chart)
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.run_now = self.add_item('Run scan now', 'scanNow:')
        self.history_row = self.add_item('History')
        self.history_menu = A.NSMenu.alloc().initWithTitle_('History')
        self.history_menu.setAutoenablesItems_(False)
        self.history_row.setSubmenu_(self.history_menu)
        self.report = self.add_item('Open latest report', 'openReport:', self.history_menu)
        self.details = self.add_item('Run details · oldest first', menu=self.history_menu)
        self.details_menu = A.NSMenu.alloc().initWithTitle_('Run details')
        self.details.setSubmenu_(self.details_menu)
        self.range_row = self.add_item('Chart range', menu=self.history_menu)
        self.range_menu = A.NSMenu.alloc().initWithTitle_('Chart range')
        for limit in (10, 25, 50):
            choice = self.range_menu.addItemWithTitle_action_keyEquivalent_(
                f'Last {limit} runs', 'chooseRange:', ''
            )
            choice.setTag_(limit)
            choice.setTarget_(self)
        self.range_row.setSubmenu_(self.range_menu)
        self.range_row.setEnabled_(True)
        self.overview = None
        self.overview_notices = None
        self.add_item('Expand scan overview…', 'showOverview:')
        self.news_window = None
        self.news_digest = None
        self.last_news_refresh = None
        self.add_item('Security news…', 'showNews:')
        self.settings = self.add_item('Settings…', 'editSettings:')
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.add_item('Quit DepWatcher', 'quitMenu:')
        self.item.setMenu_(self.menu)
        self.refresh_notices(display=True)
        # Poll local notices only. Schedule.status() may call launchctl.
        self.notice_timer = (
            NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
                5.0, self, 'pollNotices:', None, True
            )
        )
        self.notice_timer.setTolerance_(1.0)
        self.start()

    @objc.python_method
    def add_item(self, title, action=None, menu=None):
        parent = self.menu if menu is None else menu
        item = parent.addItemWithTitle_action_keyEquivalent_(title, action, '')
        if action:
            item.setTarget_(self)
        else:
            item.setEnabled_(False)
        return item

    @objc.python_method
    def render(self):
        state = self.snapshot or {}
        config = state.get('config')
        path = Path(config['path']) if config else None
        target = safe_text(path.name or str(path)) if path else 'DepWatcher'
        self.target_label.setStringValue_(target)
        self.target_label.setToolTip_(safe_text(path) if path else None)
        last = state.get('last')
        history = state.get('history', [])
        busy = self.working if not state or self.working != 'Reading schedule…' else None
        verdict = self.error or busy or _latest(last, history)
        self.verdict_label.setStringValue_(verdict)
        self.verdict_label.setToolTip_(verdict)
        width = 332
        bounds = NSMakeRect(0, 0, width, 1000)
        height = min(60, max(19, self.verdict_label.cell().cellSizeForBounds_(bounds).height))
        self.verdict_label.setFrame_(NSMakeRect(14, 4, width, height))
        self.target_label.setFrame_(NSMakeRect(14, height + 6, width, 19))
        self.header.setFrameSize_((width + 28, height + 29))
        ready = self.working is None and self.snapshot is not None
        self.settings.setEnabled_(ready)
        self.settings.setHidden_(ready and not config)
        self.run_now.setTitle_('Run scan now' if config else 'Choose a project…')
        self.run_now.setAction_('scanNow:' if config else 'editSettings:')
        self.run_now.setEnabled_(ready)
        has_report = bool(state.get('report_exists'))
        self.report.setEnabled_(has_report)
        self.history_row.setEnabled_(bool(history) or has_report)
        self.render_history()
        self.render_overview()

    @objc.python_method
    def render_history(self):
        runs = (self.snapshot or {}).get('history', [])[-self.history_limit :]
        self.chart_row.setHidden_(not runs)
        self.range_row.setTitle_(f'Chart range · last {self.history_limit} runs')
        for item in self.range_menu.itemArray():
            item.setState_(int(item.tag() == self.history_limit))
        if runs == self.visible_runs:
            return
        self.visible_runs = runs
        self.chart.show(runs)
        self.details.setEnabled_(bool(runs))
        self.details_menu.removeAllItems()
        for run in runs:
            item = self.details_menu.addItemWithTitle_action_keyEquivalent_(
                run_detail(run), 'showRun:', ''
            )
            item.setTarget_(self)

    def chooseRange_(self, sender):
        self.history_limit = sender.tag()
        self.render_history()

    def showRun_(self, sender):
        _message('Scheduled scan result', sender.title())

    @objc.python_method
    def refresh_notices(self, display=False):
        button = self.item.button()
        try:
            notices = self.alerts.pending()
        except _ERRORS as exc:
            self.overview_notices = None
            self.render_overview()
            # Do not clear a known badge based on a failed read.
            if display:
                self.displayed_notices = []
                self.notice_row.setHidden_(False)
                self.notice_row.setEnabled_(False)
                self.notice_row.setTitle_('Cannot read malware alerts')
                self.notice_row.setToolTip_(safe_text(exc))
            return
        if notices != self.overview_notices:
            self.overview_notices = notices
            self.render_overview()
        total = sum(n['malware'] for n in notices)
        count = f'{total}+' if any(not n['complete'] for n in notices) else str(total)
        button.setTitle_(count if notices else '')
        description = (
            f'DepWatcher: {count} malware detections pending review' if notices else 'DepWatcher'
        )
        button.setAccessibilityLabel_(description)
        button.setToolTip_(description if notices else 'DepWatcher · Dependency scan schedule')
        # A polling tick must never change the IDs behind an open menu action.
        if not display:
            return
        self.displayed_notices = notices
        self.notice_row.setHidden_(not notices)
        self.notice_row.setEnabled_(bool(notices))
        if notices:
            self.notice_row.setTitle_(f'Review pending alerts… ({count})')
            self.notice_row.setToolTip_('\n'.join(safe_text(n['path']) for n in notices))

    def pollNotices_(self, timer):
        self.refresh_notices()

    def reviewNotices_(self, sender):
        notices = self.displayed_notices
        if notices and _review_alerts(notices):
            try:
                self.alerts.acknowledge(notices)
            except _ERRORS as exc:
                _message('Cannot mark alerts as reviewed', str(exc))
        self.refresh_notices(display=True)

    def menuWillOpen_(self, menu):
        self.refresh_notices(display=True)
        self.start()

    @objc.python_method
    def start(self, title='Reading schedule…', operation=None):
        if self.working or self.closing:
            return
        self.working = title
        self.render()

        def work():
            problem = None
            state = None
            if operation is not None:
                try:
                    operation()
                except _ERRORS as exc:
                    problem = str(exc)
            try:
                state = self.schedule.status()
                state['report_exists'] = Path(state['report_path']).is_file()
                read_error = None
            except _ERRORS as exc:
                read_error = f'Cannot read schedule: {safe_text(exc)}'

            def finish():
                if not self.closing:
                    self.working = None
                    self.snapshot = state
                    self.error = read_error
                    self.render()
                    if problem:
                        _message('Schedule operation failed', problem)

            with objc.autorelease_pool():
                if not self.closing:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_modes_(
                        'finishWork:',
                        finish,
                        False,
                        [NSRunLoopCommonModes, A.NSEventTrackingRunLoopMode],
                    )

        self.worker = Thread(target=work, name='depwatcher-schedule')
        self.worker.start()

    def finishWork_(self, callback):
        callback()

    @objc.python_method
    def render_overview(self):
        if self.overview and self.overview.window.isVisible():
            self.overview.update(
                self.snapshot, self.verdict_label.stringValue(), self.overview_notices
            )

    def showOverview_(self, sender):
        if self.overview is None:
            self.overview = ScanOverview(self, _shield_icon(40))
        self.overview.open()
        self.refreshOverview_(sender)

    def refreshOverview_(self, sender):
        self.refresh_notices()
        self.render_overview()
        self.start()

    def showNews_(self, sender):
        if self.news_window is None:
            self.news_window = NewsWindow(self)
        self.news_window.other.setState_(A.NSControlStateValueOff)
        self.news_window.open()
        self.refreshNews_(sender)

    def toggleNews_(self, sender):
        self.render_news()

    @objc.python_method
    def render_news(self):
        reader = self.news_window
        summary = self.news_digest.render(show_all=reader.other.state() == A.NSControlStateValueOn)
        if not self.news_digest.complete and self.last_news_refresh:
            summary += f'\n\n🕒  Last successful refresh: {local_timestamp(self.last_news_refresh)}'
        reader.text.setString_(summary)

    def refreshNews_(self, sender):
        reader = self.news_window
        if not reader.refresh.isEnabled():
            return
        reader.refresh.setEnabled_(False)
        reader.other.setEnabled_(False)
        reader.text.setString_('Loading today’s advisories…')
        day = datetime.now().date()

        def work():
            digest = news.digest(day)

            def finish():
                self.news_digest = digest
                if digest.complete:
                    self.last_news_refresh = datetime.now().astimezone()
                count = digest.other_count
                noun = 'advisory' if count == 1 else 'advisories'
                reader.other.setTitle_(f'Show {count} other {noun}')
                if not count:
                    reader.other.setState_(A.NSControlStateValueOff)
                reader.other.setHidden_(not count)
                reader.other.setEnabled_(bool(count))
                self.render_news()
                reader.refresh.setEnabled_(True)

            with objc.autorelease_pool():
                if not self.closing:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_(
                        'finishWork:', finish, False
                    )

        Thread(target=work, name='depwatcher-news', daemon=True).start()

    def scanNow_(self, sender):
        self.start('Scan in progress…', self.schedule.run)

    def openReport_(self, sender):
        path = self.snapshot['report_path']
        if not Path(path).is_file() or not A.NSWorkspace.sharedWorkspace().openURL_(
            NSURL.fileURLWithPath_(path)
        ):
            _message('Cannot open the latest report', path)

    def editSettings_(self, sender):
        result = edit_settings(self.snapshot, _shield_icon(64))
        if result is not None:
            self.start('Saving settings…', partial(save_settings, self.schedule, *result))

    def quitMenu_(self, sender):
        self.closing = True
        A.NSApplication.sharedApplication().stop_(sender)

    @objc.python_method
    def close(self):
        self.closing = True
        self.notice_timer.invalidate()
        self.bar.removeStatusItem_(self.item)
        # Finish an explicitly requested write or scan after removing the menu.
        if self.worker:
            self.worker.join()


def main() -> int:
    app = A.NSApplication.sharedApplication()
    app.setActivationPolicy_(A.NSApplicationActivationPolicyAccessory)
    controller = StatusMenu.alloc().init()
    controller.install(Schedule())
    try:
        app.run()
    finally:
        controller.close()
    return 0

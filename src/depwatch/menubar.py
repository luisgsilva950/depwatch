"""Native macOS menu for the per-user depwatch schedule."""

from functools import partial
from importlib.resources import files
from pathlib import Path
from subprocess import SubprocessError
from threading import Thread

import AppKit as A
import objc
from Foundation import NSURL, NSMakeRect, NSObject, NSRunLoopCommonModes, NSTimer

from .alerts import AlertStore
from .chart import MalwareHistoryChart, run_detail
from .osv import LEVELS
from .progress import safe_text
from .scheduler import Schedule

_ERRORS = (ValueError, OSError, RuntimeError, SubprocessError)


def _shield_icon(size):
    data = files('depwatch').joinpath('depwatch.svg').read_bytes()
    image = A.NSImage.alloc().initWithData_(data)
    if image is None:
        raise RuntimeError('Cannot load the Depwatch icon.')
    image.setSize_((size, size))
    image.setTemplate_(True)
    return image


def _message(title, text):
    A.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_(title)
    alert.setInformativeText_(safe_text(text))
    alert.addButtonWithTitle_('👍  OK')
    alert.runModal()


def _label(view, text, x, y):
    label = A.NSTextField.labelWithString_(text)
    label.setFrame_(NSMakeRect(x, y, 450 - x, 21))
    view.addSubview_(label)


def _field(view, value, x, y, width):
    field = A.NSTextField.alloc().initWithFrame_(NSMakeRect(x, y, width, 24))
    field.setStringValue_(str(value))
    view.addSubview_(field)
    return field


def _check(view, title, checked, x, y, width):
    button = A.NSButton.checkboxWithTitle_target_action_(title, None, None)
    button.setState_(int(checked))
    button.setFrame_(NSMakeRect(x, y, width, 24))
    view.addSubview_(button)
    return button


def _latest(last):
    if last is None:
        return '🕓  No scan recorded'
    verdict = {
        0: '✅  Complete · no known malware found',
        1: '🚨  Complete · known malware found',
        2: '⚠️  Incomplete · see report for findings and coverage',
    }.get(last['code'], '❌  Scan failed · no verdict')
    return f'{verdict} · {safe_text(last["finished_at"])}'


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
        button.setAccessibilityLabel_('Depwatch')
        button.setToolTip_('Depwatch · Dependency scan schedule')
        self.menu = A.NSMenu.alloc().initWithTitle_('Depwatch')
        self.menu.setAutoenablesItems_(False)
        self.menu.setDelegate_(self)

        self.state_row = self.add_item('🕓  Reading schedule…')
        self.target_row = self.add_item('📁  No target selected')
        self.last_row = self.add_item('🕓  No scan recorded')
        self.chart = MalwareHistoryChart.alloc().initWithFrame_(NSMakeRect(0, 0, 340, 106))
        self.add_item('Malware per run').setView_(self.chart)
        self.range_row = self.add_item('📊  Show last 10 runs')
        self.range_menu = A.NSMenu.alloc().initWithTitle_('History range')
        for limit in (10, 25, 50):
            choice = self.range_menu.addItemWithTitle_action_keyEquivalent_(
                f'Last {limit} runs', 'chooseRange:', ''
            )
            choice.setTag_(limit)
            choice.setTarget_(self)
        self.range_row.setSubmenu_(self.range_menu)
        self.range_row.setEnabled_(True)
        self.details = self.add_item('📋  Run details · oldest first')
        self.details_menu = A.NSMenu.alloc().initWithTitle_('Run details')
        self.details.setSubmenu_(self.details_menu)
        self.notice_row = self.add_item('No pending malware alerts', 'acknowledgeNotices:')
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.settings = self.add_item('⚙️  Schedule settings…', 'editSettings:')
        self.enable = self.add_item('▶️  Enable schedule', 'enableSchedule:')
        self.disable = self.add_item('⏸️  Disable schedule', 'disableSchedule:')
        self.run_now = self.add_item('🔎  Run now', 'scanNow:')
        self.report = self.add_item('📄  Open latest report', 'openReport:')
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.add_item('🚪  Quit depwatch menu', 'quitMenu:')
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
    def add_item(self, title, action=None):
        item = self.menu.addItemWithTitle_action_keyEquivalent_(title, action, '')
        if action:
            item.setTarget_(self)
        else:
            item.setEnabled_(False)
        return item

    @objc.python_method
    def render(self):
        state = self.snapshot or {}
        config = state.get('config')
        enabled = state.get('enabled', False)
        loaded = state.get('loaded', False)
        status = '✅  Schedule enabled' if enabled else '⏸️  Schedule disabled'
        if enabled != loaded:
            status += ' · agent loaded' if loaded else ' · agent not loaded'
        self.state_row.setTitle_(self.working or self.error or status)
        self.state_row.setToolTip_(self.error)
        self.target_row.setTitle_(
            f'📁  {safe_text(Path(config["path"]).name or config["path"])}'
            f' · every {config["interval"] // 60} min'
            if config
            else '📁  No target selected'
        )
        self.target_row.setToolTip_(safe_text(config['path']) if config else None)
        last = state.get('last')
        history = state.get('history', [])
        title = _latest(last)
        if last and (not history or last['finished_at'] != history[-1]['finished_at']):
            title = f'Latest across targets: {title}'
        self.last_row.setTitle_(title)
        ready = self.working is None and self.snapshot is not None
        self.settings.setEnabled_(ready)
        self.enable.setEnabled_(bool(ready and config and not (enabled and loaded)))
        self.disable.setEnabled_(bool(ready and (enabled or loaded)))
        self.run_now.setEnabled_(bool(ready and config))
        self.report.setEnabled_(bool(state.get('report_exists')))
        self.render_history()

    @objc.python_method
    def render_history(self):
        runs = (self.snapshot or {}).get('history', [])[-self.history_limit :]
        self.range_row.setTitle_(f'📊  Show last {self.history_limit} runs')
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
        _message('📋  Scheduled scan result', sender.title())

    @objc.python_method
    def refresh_notices(self, display=False):
        button = self.item.button()
        try:
            notices = self.alerts.pending()
        except _ERRORS as exc:
            # Do not clear a known badge based on a failed read.
            if display:
                self.displayed_notices = []
                self.notice_row.setHidden_(False)
                self.notice_row.setEnabled_(False)
                self.notice_row.setTitle_('⚠️  Cannot read malware alerts')
                self.notice_row.setToolTip_(safe_text(exc))
            return
        total = sum(n['malware'] for n in notices)
        count = f'{total}+' if any(not n['complete'] for n in notices) else str(total)
        button.setTitle_(count if notices else '')
        description = (
            f'Depwatch: {count} malware detections pending review' if notices else 'Depwatch'
        )
        button.setAccessibilityLabel_(description)
        button.setToolTip_(description if notices else 'Depwatch · Dependency scan schedule')
        # A polling tick must never change the IDs behind an open menu action.
        if not display:
            return
        self.displayed_notices = notices
        self.notice_row.setHidden_(not notices)
        self.notice_row.setEnabled_(bool(notices))
        if notices:
            path = notices[0]['path']
            target = safe_text(Path(path).name or path)
            if len(target) > 36:
                target = target[:35] + '…'
            others = f' + {len(notices) - 1} more' if len(notices) > 1 else ''
            self.notice_row.setTitle_(f'🚨  {count} malware · {target}{others} · Acknowledge')
            self.notice_row.setToolTip_(
                '\n'.join(
                    f'{safe_text(n["path"])} · {n["malware"]} malware'
                    + ('' if n['complete'] else ' (lower bound)')
                    for n in notices
                )
            )

    def pollNotices_(self, timer):
        self.refresh_notices()

    def acknowledgeNotices_(self, sender):
        try:
            self.alerts.acknowledge(self.displayed_notices)
        except _ERRORS as exc:
            _message('❌  Cannot acknowledge alerts', str(exc))
        self.refresh_notices(display=True)

    def menuWillOpen_(self, menu):
        self.refresh_notices(display=True)
        self.start()

    @objc.python_method
    def start(self, title='🕓  Reading schedule…', operation=None):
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
                read_error = f'❌  Cannot read schedule: {safe_text(exc)}'

            def finish():
                if not self.closing:
                    self.working = None
                    self.snapshot = state
                    self.error = read_error
                    self.render()
                    if problem:
                        _message('❌  Schedule operation failed', problem)

            with objc.autorelease_pool():
                if not self.closing:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_modes_(
                        'finishWork:',
                        finish,
                        False,
                        [NSRunLoopCommonModes, A.NSEventTrackingRunLoopMode],
                    )

        self.worker = Thread(target=work, name='depwatch-schedule')
        self.worker.start()

    def finishWork_(self, callback):
        callback()

    def enableSchedule_(self, sender):
        self.start('🕓  Enabling schedule…', self.schedule.enable)

    def disableSchedule_(self, sender):
        self.start('🕓  Disabling schedule…', self.schedule.disable)

    def scanNow_(self, sender):
        self.start('🔎  Scan in progress…', self.schedule.run)

    def openReport_(self, sender):
        path = self.snapshot['report_path']
        if not Path(path).is_file() or not A.NSWorkspace.sharedWorkspace().openURL_(
            NSURL.fileURLWithPath_(path)
        ):
            _message('❌  Cannot open the latest report', path)

    def browseTarget_(self, sender):
        panel = A.NSOpenPanel.openPanel()
        panel.setTitle_('📁  Choose a project folder or manifest')
        panel.setPrompt_('📁  Choose')
        panel.setCanChooseFiles_(True)
        panel.setCanChooseDirectories_(True)
        panel.setAllowsMultipleSelection_(False)
        if panel.runModal() == A.NSModalResponseOK:
            self.path_field.setStringValue_(panel.URL().path())

    def editSettings_(self, sender):
        config = self.snapshot['config'] or {}
        A.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
        alert = A.NSAlert.alloc().init()
        alert.setIcon_(_shield_icon(64))
        alert.setMessageText_('⚙️  Schedule settings')
        alert.setInformativeText_(
            'ℹ️  Leave a filter group unchecked to include all values. '
            'Saving does not enable a disabled schedule.'
        )
        alert.addButtonWithTitle_('💾  Save')
        alert.addButtonWithTitle_('✖️  Cancel')
        view = A.NSView.alloc().initWithFrame_(NSMakeRect(0, 0, 460, 275))
        alert.setAccessoryView_(view)

        _label(view, '📁  Folder or manifest', 0, 249)
        path = _field(view, config.get('path', ''), 0, 219, 329)
        path.setPlaceholderString_('📁  Absolute path')
        self.path_field = path
        browse = A.NSButton.buttonWithTitle_target_action_('📁  Choose…', self, 'browseTarget:')
        browse.setFrame_(NSMakeRect(333, 216, 126, 31))
        view.addSubview_(browse)

        _label(view, '⏱️  Interval in minutes', 0, 181)
        minutes = _field(view, config.get('interval', 21600) // 60, 222, 181, 112)
        _label(view, '🔎  Finding types', 0, 147)
        types = {
            name: _check(
                view, f'🔎  {name.title()}', name in config.get('types', ()), i * 208, 121, 207
            )
            for i, name in enumerate(('malware', 'vulnerability'))
        }
        _label(view, '🎚️  Severity levels', 0, 89)
        levels = {
            name: _check(
                view,
                f'🎚️  {name.title()}',
                name in config.get('severities', ()),
                i % 3 * 152,
                64 - i // 3 * 26,
                151,
            )
            for i, name in enumerate(LEVELS)
        }
        tree = _check(view, '🌳  Include dependency trees', config.get('tree', False), 0, 2, 450)
        try:
            while alert.runModal() == A.NSAlertFirstButtonReturn:
                target = Path(path.stringValue())
                if not target.is_absolute():
                    _message('📁  Choose a folder or manifest', 'Enter an absolute path.')
                    continue
                try:
                    interval = int(minutes.stringValue()) * 60
                except ValueError:
                    _message('⏱️  Invalid interval', 'Enter a whole number of minutes.')
                    continue
                updated = {
                    'path': str(target),
                    'interval': interval,
                    'types': [k for k, box in types.items() if box.state()],
                    'severities': [k for k, box in levels.items() if box.state()],
                    'tree': bool(tree.state()),
                }
                self.start('💾  Saving settings…', partial(self.schedule.configure, updated))
                break
        finally:
            self.path_field = None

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

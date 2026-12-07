"""Native schedule editor. The modal edits a draft; only its caller starts worker I/O."""

from pathlib import Path

import AppKit as A
import objc
from Foundation import NSURL, NSMakeRect, NSObject

from .osv import LEVELS

_WIDTH = 448
_FOOTER = 58
_ADVANCED = 188
_UNITS = {'seconds': 1, 'minutes': 60, 'hours': 3600, 'days': 86400}


def save_settings(schedule, config, enabled):
    """Apply the requested state on the caller's worker, not the AppKit thread."""
    state = schedule.status()
    installed, loaded = state['enabled'], state['loaded']
    previous = state['config']
    if enabled or previous != config:
        schedule.validate_config(config)
    # Stop before reconfiguring: an interval edit would otherwise restart an agent
    # the user is disabling. A loaded agent without its plist must also be stopped
    # before enable() can install it. Schedule checks ownership before either action.
    if (installed or loaded) and (not enabled or not installed):
        schedule.disable()
        installed = loaded = False
    if previous != config:
        schedule.configure(config)
        # configure installs and starts an existing plist when the interval changes.
        if installed and (not previous or previous['interval'] != config['interval']):
            loaded = True
    if enabled and not (installed and loaded):
        schedule.enable()


def _place(view, control, x, y, w, h):
    control.setFrame_(NSMakeRect(x, y, w, h))
    view.addSubview_(control)
    return control


def _label(view, text, x, y, width):
    return _place(view, A.NSTextField.labelWithString_(text), x, y, width, 20)


def _field(view, label, text, x, y, width):
    field = A.NSTextField.alloc().init()
    field.setStringValue_(text)
    field.setAccessibilityLabel_(label)
    return _place(view, field, x, y, width, 24)


def _checkbox(view, title, selected, x, y, width):
    box = A.NSButton.checkboxWithTitle_target_action_(title, None, None)
    box.setState_(int(selected))
    return _place(view, box, x, y, width, 22)


class _SettingsPanel(NSObject, protocols=[objc.protocolNamed('NSWindowDelegate')]):
    @objc.python_method
    def build(self, snapshot, icon):
        self.config = snapshot['config'] or {}
        self.icon = icon
        self.result = None
        self.options = None
        self.expanded = False
        mismatch = snapshot['enabled'] != snapshot['loaded']
        extra = 23 if mismatch else 0
        height = 204 + extra
        self.panel = A.NSPanel.alloc().initWithContentRect_styleMask_backing_defer_(
            NSMakeRect(0, 0, _WIDTH, height + _FOOTER),
            A.NSWindowStyleMaskTitled | A.NSWindowStyleMaskClosable,
            A.NSBackingStoreBuffered,
            False,
        )
        self.panel.setTitle_('DepWatcher Settings')
        self.panel.setReleasedWhenClosed_(False)
        self.panel.setHidesOnDeactivate_(False)
        self.panel.setDelegate_(self)
        content = self.panel.contentView()
        top = self.top = _place(content, A.NSView.alloc().init(), 0, _FOOTER, _WIDTH, height)
        shield = A.NSImageView.alloc().init()
        shield.setImage_(icon)
        shield.setImageScaling_(A.NSImageScaleProportionallyUpOrDown)
        shield.setAccessibilityElement_(False)
        _place(top, shield, 20, 156 + extra, 34, 34)
        heading = _label(top, 'Scan settings', 63, 163 + extra, 340)
        heading.setFont_(A.NSFont.boldSystemFontOfSize_(16))

        _label(top, 'Project folder or manifest', 22, 128 + extra, 370)
        self.path = _field(
            top, 'Project folder or manifest', self.config.get('path', ''), 22, 102 + extra, 309
        )
        self.path.setPlaceholderString_('Choose a project or enter its path')
        choose = A.NSButton.buttonWithTitle_target_action_('Choose…', self, 'browse:')
        _place(top, choose, 333, 98 + extra, 96, 32)
        self.panel.setInitialFirstResponder_(choose)

        _label(top, 'Scan every', 22, 69 + extra, 84)
        interval = self.config.get('interval', 6 * 3600)
        unit = next(name for name in reversed(_UNITS) if interval % _UNITS[name] == 0)
        self.amount = _field(
            top, 'Scan interval', str(interval // _UNITS[unit]), 109, 67 + extra, 69
        )
        self.units = A.NSPopUpButton.alloc().initWithFrame_pullsDown_(
            NSMakeRect(185, 63 + extra, 110, 32), False
        )
        self.units.addItemsWithTitles_(list(_UNITS))
        self.units.selectItemWithTitle_(unit)
        self.units.setAccessibilityLabel_('Interval unit')
        top.addSubview_(self.units)
        self.recurring = _checkbox(
            top, 'Run recurring scans', snapshot['enabled'], 21, 36 + extra, 370
        )
        if mismatch:
            issue = 'Agent is not running.' if snapshot['enabled'] else 'Agent is still running.'
            note = _label(top, f'{issue} Save to apply this setting.', 40, 36, 392)
            note.setTextColor_(A.NSColor.secondaryLabelColor())

        self.disclosure = A.NSButton.buttonWithTitle_target_action_(
            'Advanced', self, 'toggleAdvanced:'
        )
        self.disclosure.setBordered_(False)
        self.disclosure.setAlignment_(A.NSTextAlignmentLeft)
        self.disclosure.setImagePosition_(A.NSImageLeft)
        _place(top, self.disclosure, 21, 4, 128, 25)
        self.update_disclosure()

        separator = A.NSBox.alloc().init()
        separator.setBoxType_(A.NSBoxSeparator)
        _place(content, separator, 0, _FOOTER - 1, _WIDTH, 1)
        cancel = A.NSButton.buttonWithTitle_target_action_('Cancel', self, 'cancel:')
        cancel.setKeyEquivalent_('\x1b')
        _place(content, cancel, _WIDTH - 197, 13, 90, 32)
        save = A.NSButton.buttonWithTitle_target_action_('Save', self, 'save:')
        save.setKeyEquivalent_('\r')
        _place(content, save, _WIDTH - 109, 13, 90, 32)
        self.panel.setDefaultButtonCell_(save.cell())
        self.panel.center()

    @objc.python_method
    def update_disclosure(self):
        if hasattr(A.NSImage, 'imageWithSystemSymbolName_accessibilityDescription_'):
            symbol = 'chevron.down' if self.expanded else 'chevron.right'
            self.disclosure.setImage_(
                A.NSImage.imageWithSystemSymbolName_accessibilityDescription_(symbol, None)
            )
        else:
            self.disclosure.setTitle_('Hide Advanced' if self.expanded else 'Show Advanced')
        self.disclosure.setAccessibilityExpanded_(self.expanded)
        self.disclosure.setToolTip_('Hide scan filters' if self.expanded else 'Show scan filters')

    @objc.python_method
    def build_options(self):
        view = self.options = _place(
            self.panel.contentView(), A.NSView.alloc().init(), 0, _FOOTER, _WIDTH, _ADVANCED
        )
        hint = _label(view, 'Leave a group unchecked to include all values.', 22, 161, 405)
        hint.setTextColor_(A.NSColor.secondaryLabelColor())
        _label(view, 'Finding types', 22, 136, 400)
        self.types = {
            name: _checkbox(
                view, name.title(), name in self.config.get('types', ()), 21 + i * 140, 114, 139
            )
            for i, name in enumerate(('malware', 'vulnerability'))
        }
        _label(view, 'Severity levels', 22, 87, 400)
        self.levels = {
            name: _checkbox(
                view,
                name.title(),
                name in self.config.get('severities', ()),
                21 + (i % 3) * 140,
                65 - (i // 3) * 24,
                139,
            )
            for i, name in enumerate(LEVELS)
        }
        self.tree = _checkbox(
            view, 'Include dependency trees', self.config.get('tree', False), 21, 10, 405
        )

    def toggleAdvanced_(self, sender):
        self.expanded = not self.expanded
        delta = _ADVANCED if self.expanded else -_ADVANCED
        frame = self.panel.frame()
        frame.origin.y -= delta
        frame.size.height += delta
        self.panel.setFrame_display_(frame, False)
        self.top.setFrameOrigin_((0, _FOOTER + (_ADVANCED if self.expanded else 0)))
        if self.options is None:
            self.build_options()
        self.options.setHidden_(not self.expanded)
        self.update_disclosure()
        self.panel.recalculateKeyViewLoop()
        self.panel.displayIfNeeded()

    def browse_(self, sender):
        picker = A.NSOpenPanel.openPanel()
        picker.setTitle_('Choose a project folder or manifest')
        picker.setPrompt_('Choose')
        picker.setCanChooseDirectories_(True)
        picker.setCanChooseFiles_(True)
        picker.setAllowsMultipleSelection_(False)
        current = Path(self.path.stringValue())
        if current.is_absolute():
            directory = current if current.is_dir() else current.parent
            picker.setDirectoryURL_(NSURL.fileURLWithPath_(str(directory)))
        if picker.runModal() == A.NSModalResponseOK:
            self.path.setStringValue_(picker.URL().path())

    @objc.python_method
    def invalid(self, control, title, explanation):
        alert = A.NSAlert.alloc().init()
        alert.setIcon_(self.icon)
        alert.setMessageText_(title)
        alert.setInformativeText_(explanation)
        alert.runModal()
        self.panel.makeFirstResponder_(control)
        control.selectText_(self)

    def save_(self, sender):
        target = Path(self.path.stringValue())
        if not target.is_absolute() or not (target.is_dir() or target.is_file()):
            self.invalid(
                self.path,
                'Choose a project folder or manifest',
                'Enter the absolute path to an existing folder or file.',
            )
            return
        try:
            seconds = int(self.amount.stringValue()) * _UNITS[self.units.titleOfSelectedItem()]
        except ValueError:
            seconds = 0
        if not 60 <= seconds <= 365 * 86400:
            self.invalid(
                self.amount,
                'Invalid scan interval',
                'Use a whole number and an interval from 1 minute to 365 days.',
            )
            return
        config = {
            'types': [],
            'severities': [],
            'tree': False,
            **self.config,
            'path': str(target),
            'interval': seconds,
        }
        if self.options is not None:
            for key, group in [('types', self.types), ('severities', self.levels)]:
                selected = [name for name, box in group.items() if box.state()]
                if set(selected) != set(config[key]):
                    config[key] = selected
            config['tree'] = bool(self.tree.state())
        self.result = config, bool(self.recurring.state())
        A.NSApp().stopModalWithCode_(A.NSModalResponseOK)

    def cancel_(self, sender):
        A.NSApp().stopModalWithCode_(A.NSModalResponseCancel)

    def windowShouldClose_(self, window):
        self.cancel_(window)
        return False


def edit_settings(snapshot, icon):
    """Run on the main thread. Cancel (including Escape or close) discards the draft."""
    app = A.NSApplication.sharedApplication()
    editor = _SettingsPanel.alloc().init()
    editor.build(snapshot, icon)
    app.activateIgnoringOtherApps_(True)
    try:
        app.runModalForWindow_(editor.panel)
        return editor.result
    finally:
        editor.panel.setDelegate_(None)
        editor.panel.orderOut_(None)
        editor.panel.close()

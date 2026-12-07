"""A retained, resizable AppKit reader with a manual refresh action."""

import AppKit as A
from Foundation import NSMakeRect


class ReaderWindow:
    def __init__(self, title, target, action):
        style = (
            A.NSWindowStyleMaskTitled | A.NSWindowStyleMaskClosable | A.NSWindowStyleMaskResizable
        )
        self.window = A.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            NSMakeRect(0, 0, 680, 490), style, A.NSBackingStoreBuffered, False
        )
        self.window.setTitle_(title)
        self.window.setReleasedWhenClosed_(False)
        self.window.setContentMinSize_((420, 320))
        self.window.center()
        content = self.window.contentView()
        self.refresh = A.NSButton.buttonWithTitle_target_action_('Refresh', target, action)
        self.refresh.setFrame_(NSMakeRect(580, 448, 84, 30))
        self.refresh.setAutoresizingMask_(A.NSViewMinXMargin | A.NSViewMinYMargin)
        content.addSubview_(self.refresh)
        scroll = A.NSScrollView.alloc().initWithFrame_(NSMakeRect(16, 16, 648, 424))
        scroll.setAutoresizingMask_(A.NSViewWidthSizable | A.NSViewHeightSizable)
        scroll.setHasVerticalScroller_(True)
        self.text = A.NSTextView.alloc().initWithFrame_(scroll.contentView().bounds())
        self.text.setEditable_(False)
        self.text.setFont_(A.NSFont.systemFontOfSize_(14))
        self.text.setTextContainerInset_((12, 10))
        self.text.setAutoresizingMask_(A.NSViewWidthSizable)
        self.text.textContainer().setWidthTracksTextView_(True)
        self.text.setAccessibilityLabel_(title)
        scroll.setDocumentView_(self.text)
        content.addSubview_(scroll)

    def open(self):
        A.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
        self.window.makeKeyAndOrderFront_(None)


class NewsWindow(ReaderWindow):
    def __init__(self, target):
        super().__init__('Security news', target, 'refreshNews:')
        self.other = A.NSButton.checkboxWithTitle_target_action_(
            'Show 0 other advisories', target, 'toggleNews:'
        )
        self.other.setFrame_(NSMakeRect(16, 448, 300, 30))
        self.other.setAutoresizingMask_(A.NSViewMinYMargin)
        self.other.setHidden_(True)
        self.window.contentView().addSubview_(self.other)

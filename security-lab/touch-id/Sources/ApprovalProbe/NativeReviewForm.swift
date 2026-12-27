import AppKit

@MainActor
public final class NativeReviewForm: NSView {
    public let share = NSButton(checkboxWithTitle: "Share command output with the agent (test preference)", target: nil, action: nil)
    public let requestText = NSTextView(frame: NSRect(x: 0, y: 0, width: 532, height: 192))
    public let approve = NSButton(title: "Approve with Touch ID", target: nil, action: nil)
    public let deny = NSButton(title: "Deny", target: nil, action: nil)
    public let expiry = NSTextField(labelWithString: "")
    private let review: any NativeReviewContent
    private let details: String
    private let commandScroll = NSScrollView()
    public override var isFlipped: Bool { true }

    public init(review: any NativeReviewContent, shareOutputByDefault: Bool = ReviewPreferences.shareOutputByDefault()) throws {
        self.review = review; details = try review.reviewText()
        super.init(frame: NSRect(x: 0, y: 0, width: 580, height: 562))
        let icon = NSImageView(frame: NSRect(x: 24, y: 21, width: 24, height: 24))
        icon.image = NSImage(systemSymbolName: "shield", accessibilityDescription: nil)?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 24, weight: .regular))
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.contentTintColor = .labelColor
        addSubview(icon)
        let title = label(review.title, frame: NSRect(x: 58, y: 21, width: 498, height: 30))
        title.font = .systemFont(ofSize: 20, weight: .semibold)
        expiry.frame = NSRect(x: 24, y: 55, width: 532, height: 22)
        expiry.alignment = .right; expiry.textColor = .secondaryLabelColor
        expiry.font = .monospacedDigitSystemFont(ofSize: 13, weight: .regular)
        expiry.setAccessibilityLabel("Approval time remaining")
        addSubview(expiry)
        label(review.subtitle, frame: NSRect(x: 24, y: 85, width: 532, height: 22), muted: true)
        label("What you’re approving", frame: NSRect(x: 24, y: 116, width: 532, height: 22), muted: true)
        let purpose = label(review.purposeText, frame: NSRect(x: 24, y: 144, width: 532, height: 40))
        purpose.font = .systemFont(ofSize: 15)
        purpose.lineBreakMode = .byWordWrapping; purpose.maximumNumberOfLines = 2
        label(review.commandLabel, frame: NSRect(x: 24, y: 191, width: 532, height: 22), muted: true)
        requestText.string = review.commandText()
        requestText.isEditable = false; requestText.isSelectable = true
        requestText.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        requestText.textColor = .labelColor; requestText.backgroundColor = .controlBackgroundColor
        requestText.textContainer?.widthTracksTextView = true
        requestText.isHorizontallyResizable = false; requestText.isVerticallyResizable = true
        requestText.textContainerInset = NSSize(width: 12, height: 12)
        let scroll = commandScroll
        scroll.frame = NSRect(x: 24, y: 218, width: 532, height: 192)
        scroll.autoresizingMask = [.width, .height]
        scroll.verticalLineScroll = 24; scroll.verticalPageScroll = 96
        scroll.autohidesScrollers = true
        requestText.minSize = NSSize(width: 0, height: 192)
        requestText.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        requestText.autoresizingMask = [.width]
        requestText.textContainer?.containerSize = NSSize(width: 508, height: CGFloat.greatestFiniteMagnitude)
        scroll.documentView = requestText; scroll.hasVerticalScroller = true; scroll.borderType = .noBorder
        scroll.backgroundColor = .controlBackgroundColor
        scroll.wantsLayer = true; scroll.layer?.cornerRadius = 12; scroll.layer?.masksToBounds = true
        addSubview(scroll)
        let detailsButton = NSButton(title: "Details…", target: self, action: #selector(showDetails))
        detailsButton.frame = NSRect(x: 24, y: 421, width: 100, height: 28)
        detailsButton.autoresizingMask = [.minYMargin]
        addSubview(detailsButton)
        share.title = review.outputLabel
        share.frame = NSRect(x: 24, y: 461, width: 532, height: 26); share.state = shareOutputByDefault ? .on : .off
        share.autoresizingMask = [.width, .minYMargin]
        addSubview(share)
        approve.frame = NSRect(x: 24, y: 506, width: 414, height: 32)
        deny.frame = NSRect(x: 450, y: 506, width: 106, height: 32)
        approve.autoresizingMask = [.width, .minYMargin]
        deny.autoresizingMask = [.minXMargin, .minYMargin]
        expiry.autoresizingMask = [.width]
        for button in [approve, deny] { button.bezelStyle = .rounded; button.controlSize = .large; addSubview(button) }
        approve.keyEquivalent = "\r"; approve.keyEquivalentModifierMask = []
        deny.keyEquivalent = "\u{1b}"; deny.keyEquivalentModifierMask = []
        refresh(now: Int64(Date().timeIntervalSince1970))
    }

    @available(*, unavailable)
    public required init?(coder: NSCoder) { fatalError("Not supported") }

    @discardableResult
    private func label(_ text: String, frame: NSRect, muted: Bool = false) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.toolTip = text
        label.frame = frame
        label.autoresizingMask = [.width]
        label.textColor = muted ? .secondaryLabelColor : .labelColor
        addSubview(label)
        return label
    }

    public override func layout() {
        super.layout()
        guard let container = requestText.textContainer, let manager = requestText.layoutManager else { return }
        let width = commandScroll.contentSize.width
        requestText.setFrameSize(NSSize(width: width, height: requestText.frame.height))
        container.containerSize = NSSize(width: max(1, width - 24), height: CGFloat.greatestFiniteMagnitude)
        manager.ensureLayout(for: container)
        requestText.setFrameSize(NSSize(width: width, height: max(commandScroll.contentSize.height, manager.usedRect(for: container).height + 24)))
    }

    public func refresh(now: Int64) {
        let remaining = max(0, review.expiresAt - now)
        expiry.stringValue = remaining == 0 ? "Approval expired" : "Approve within \(remaining / 60):\(String(format: "%02d", remaining % 60))"
        deny.title = remaining == 0 ? "Close" : "Deny"
        approve.isEnabled = now >= review.createdAt && now < review.expiresAt
        share.isEnabled = approve.isEnabled
    }

    @objc private func showDetails() {
        let alert = NSAlert()
        alert.messageText = "Request details"
        let text = NSTextView(frame: NSRect(x: 0, y: 0, width: 532, height: 320))
        text.string = details; text.isEditable = false; text.isSelectable = true
        text.font = .systemFont(ofSize: 13); text.textColor = .labelColor
        text.textContainer?.widthTracksTextView = true
        text.isHorizontallyResizable = false; text.isVerticallyResizable = true
        text.setAccessibilityLabel("Complete request details")
        let scroll = NSScrollView(frame: text.frame)
        scroll.documentView = text; scroll.hasVerticalScroller = true
        alert.accessoryView = scroll
        alert.addButton(withTitle: "Back to review")
        alert.runModal()
    }
}

@MainActor
public final class NativeReviewPanel: NSPanel, NSWindowDelegate {
    public let form: NativeReviewForm
    public private(set) var wasDenied = false

    public init(review: any NativeReviewContent) throws {
        form = try NativeReviewForm(review: review)
        super.init(contentRect: form.bounds, styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        contentMinSize = form.bounds.size
        title = review.title; titleVisibility = .hidden
        contentView = form; delegate = self
        isReleasedWhenClosed = false
        defaultButtonCell = form.approve.cell as? NSButtonCell
        form.approve.target = self; form.approve.action = #selector(approveReview)
        form.deny.target = self; form.deny.action = #selector(denyReview)
    }

    public func runReview() -> Bool {
        let timer = Timer(timeInterval: 1, target: self, selector: #selector(updateExpiry), userInfo: nil, repeats: true)
        RunLoop.main.add(timer, forMode: .modalPanel)
        defer { timer.invalidate(); orderOut(nil) }
        center(); makeKeyAndOrderFront(nil)
        return NSApplication.shared.runModal(for: self) == .OK
    }

    @objc private func updateExpiry() { form.refresh(now: Int64(Date().timeIntervalSince1970)) }
    @objc private func approveReview() {
        updateExpiry()
        if form.approve.isEnabled { NSApplication.shared.stopModal(withCode: .OK) }
    }
    @objc private func denyReview() { wasDenied = true; NSApplication.shared.stopModal(withCode: .cancel) }
    public func windowWillClose(_ notification: Notification) { NSApplication.shared.stopModal(withCode: .cancel) }
}

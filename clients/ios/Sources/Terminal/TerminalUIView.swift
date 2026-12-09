import SwiftUI
import UIKit

private struct SnapshotPayload: Decodable {
    struct ColorSpec: Decodable {
        let k: String
        let i: Int?
        let r: UInt8?
        let g: UInt8?
        let b: UInt8?
    }
    struct CellSpec: Decodable {
        let t: String
        let w: Int
        let fg: ColorSpec
        let bg: ColorSpec
        let b: Bool
        let i: Bool?
        let u: Bool?
        let r: Bool?
        let s: Bool?
    }
    struct CursorSpec: Decodable {
        let row: Int
        let col: Int
        let visible: Bool
    }
    let cols: Int
    let rows: Int
    let scrollback: Int
    let bracketed_paste: Bool?
    let cursor: CursorSpec
    let lines: [[CellSpec]]
}

final class TerminalCanvasUIView: UIView, UIKeyInput {
    private static let ansi16: [UIColor] = [
        UIColor(red: 0.12, green: 0.16, blue: 0.23, alpha: 1),
        UIColor(red: 0.70, green: 0.23, blue: 0.28, alpha: 1),
        UIColor(red: 0.18, green: 0.49, blue: 0.39, alpha: 1),
        UIColor(red: 0.66, green: 0.45, blue: 0.14, alpha: 1),
        UIColor(red: 0.18, green: 0.29, blue: 0.40, alpha: 1),
        UIColor(red: 0.45, green: 0.31, blue: 0.59, alpha: 1),
        UIColor(red: 0.16, green: 0.46, blue: 0.49, alpha: 1),
        UIColor(red: 0.39, green: 0.45, blue: 0.55, alpha: 1),
        UIColor(red: 0.29, green: 0.34, blue: 0.42, alpha: 1),
        UIColor(red: 0.88, green: 0.31, blue: 0.36, alpha: 1),
        UIColor(red: 0.22, green: 0.66, blue: 0.51, alpha: 1),
        UIColor(red: 0.82, green: 0.58, blue: 0.19, alpha: 1),
        UIColor(red: 0.26, green: 0.45, blue: 0.67, alpha: 1),
        UIColor(red: 0.61, green: 0.42, blue: 0.80, alpha: 1),
        UIColor(red: 0.21, green: 0.63, blue: 0.67, alpha: 1),
        UIColor(red: 0.56, green: 0.63, blue: 0.72, alpha: 1),
    ]
    var autocorrectionType: UITextAutocorrectionType { get { .no } set {} }
    var autocapitalizationType: UITextAutocapitalizationType { get { .none } set {} }
    var spellCheckingType: UITextSpellCheckingType { get { .no } set {} }
    var smartQuotesType: UITextSmartQuotesType { get { .no } set {} }
    var smartDashesType: UITextSmartDashesType { get { .no } set {} }
    var smartInsertDeleteType: UITextSmartInsertDeleteType { get { .no } set {} }

    var session: TerminalSessionModel? {
        didSet {
            if oldValue?.id != session?.id {
                cachedSnap = nil
                cachedKey = nil
                scrollOffset = 0
                syncGridSize(force: true)
            }
            setNeedsDisplay()
        }
    }
    var ctrlSticky = false {
        didSet { accessoryBar.updateCtrlState(ctrlSticky) }
    }
    var altSticky = false {
        didSet { accessoryBar.updateAltState(altSticky) }
    }

    private let font = UIFont.monospacedSystemFont(ofSize: 13.5, weight: .regular)
    private let boldFont = UIFont.monospacedSystemFont(ofSize: 13.5, weight: .semibold)
    private lazy var italicFont: UIFont = {
        let desc = font.fontDescriptor.withSymbolicTraits(.traitItalic) ?? font.fontDescriptor
        return UIFont(descriptor: desc, size: 13.5)
    }()
    private lazy var cellWidth: CGFloat = ceil(("M" as NSString).size(withAttributes: [.font: font]).width)
    private lazy var cellHeight: CGFloat = ceil(font.lineHeight + 2)
    private var lastGrid: (Int, Int) = (80, 24)
    private var scrollOffset: Int = 0
    private var cachedSnap: SnapshotPayload?
    private var cachedKey: (UUID, UInt64, Int)?

    fileprivate var currentBracketedPaste: Bool { cachedSnap?.bracketed_paste ?? false }

    private lazy var accessoryBar = TerminalAccessoryBar(frame: CGRect(x: 0, y: 0, width: 320, height: 42), owner: self)

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = UIColor(red: 0.976, green: 0.980, blue: 0.988, alpha: 1.0)
        isOpaque = true
        let tap = UITapGestureRecognizer(target: self, action: #selector(handleTap))
        addGestureRecognizer(tap)
        let pan = UIPanGestureRecognizer(target: self, action: #selector(handlePan(_:)))
        addGestureRecognizer(pan)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override var canBecomeFirstResponder: Bool { true }
    override var inputAccessoryView: UIView? { accessoryBar }
    var hasText: Bool { true }

    @objc private func handleTap() {
        becomeFirstResponder()
    }

    @objc private func handlePan(_ gr: UIPanGestureRecognizer) {
        let dy = gr.translation(in: self).y
        let deltaLines = Int(dy / cellHeight)
        if deltaLines != 0 {
            let maxScroll = cachedSnap?.scrollback ?? 0
            scrollOffset = min(maxScroll, max(0, scrollOffset + deltaLines))
            gr.setTranslation(.zero, in: self)
            setNeedsDisplay()
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        syncGridSize(force: false)
    }

    private func syncGridSize(force: Bool) {
        guard bounds.width > 16, bounds.height > 12 else { return }
        let cols = max(20, Int((bounds.width - 16) / cellWidth))
        let rows = max(8, Int((bounds.height - 12) / cellHeight))
        if force || cols != lastGrid.0 || rows != lastGrid.1 {
            lastGrid = (cols, rows)
            session?.resize(cols: cols, rows: rows)
        }
    }

    func insertText(_ text: String) {
        if scrollOffset != 0 {
            scrollOffset = 0
            setNeedsDisplay()
        }
        if ctrlSticky, let ascii = text.first?.asciiValue {
            let upper = (ascii >= 97 && ascii <= 122) ? (ascii - 32) : ascii
            if upper >= 64 && upper <= 95 {
                let ctrlByte = Data([upper - 64])
                if let str = String(data: ctrlByte, encoding: .utf8) {
                    session?.sendUTF8(str)
                }
                ctrlSticky = false
                return
            }
        }
        if altSticky {
            session?.sendUTF8("\u{1B}" + text)
            altSticky = false
            return
        }
        let normalized = text
            .replacingOccurrences(of: "\r\n", with: "\r")
            .replacingOccurrences(of: "\n", with: "\r")
        session?.sendUTF8(normalized)
    }

    func deleteBackward() {
        if scrollOffset != 0 {
            scrollOffset = 0
            setNeedsDisplay()
        }
        session?.sendKey(keyCode: 3, modifiers: 0) // KeyCode::Backspace
    }

    func sendSpecialKey(_ keyCode: Int32) {
        if scrollOffset != 0 {
            scrollOffset = 0
            setNeedsDisplay()
        }
        var mods: Int32 = 0
        if altSticky { mods |= 2; altSticky = false }
        if ctrlSticky { mods |= 4; ctrlSticky = false }
        session?.sendKey(keyCode: keyCode, modifiers: mods)
    }

    override func draw(_ rect: CGRect) {
        guard let ctx = UIGraphicsGetCurrentContext(), let sess = session else {
            return
        }
        let maxKnown = cachedSnap?.scrollback ?? Int.max
        let clampedOffset = min(max(0, scrollOffset), maxKnown)
        scrollOffset = clampedOffset

        let key = (sess.id, sess.damageTick, clampedOffset)
        if cachedSnap == nil || cachedKey == nil || cachedKey! != key {
            guard let jsonStr = sess.snapshotJSON(scrollOffset: clampedOffset),
                  let decoded = try? JSONDecoder().decode(SnapshotPayload.self, from: Data(jsonStr.utf8)) else {
                return
            }
            cachedSnap = decoded
            cachedKey = key
        }
        guard let snap = cachedSnap else { return }

        let padX: CGFloat = 8
        let padY: CGFloat = 6
        let fgDefault = UIColor(red: 0.11, green: 0.13, blue: 0.17, alpha: 1.0)
        let bgDefault = UIColor(red: 0.976, green: 0.980, blue: 0.988, alpha: 1.0)

        for (rIdx, row) in snap.lines.enumerated() {
            let y = padY + CGFloat(rIdx) * cellHeight
            for (cIdx, cell) in row.enumerated() {
                if cell.w == 0 { continue }
                let x = padX + CGFloat(cIdx) * cellWidth
                let spanW = CGFloat(max(1, cell.w)) * cellWidth

                let isRev = cell.r ?? false
                var fgColor = resolveColor(cell.fg, fallback: fgDefault)
                var bgColor: UIColor? = (cell.bg.k != "bg") ? resolveColor(cell.bg, fallback: bgDefault) : nil
                if isRev {
                    let prevFg = fgColor
                    fgColor = bgColor ?? bgDefault
                    bgColor = prevFg
                }

                if let fillBg = bgColor {
                    ctx.setFillColor(fillBg.cgColor)
                    ctx.fill(CGRect(x: x, y: y, width: spanW, height: cellHeight))
                }
                if !cell.t.isEmpty {
                    let useFont = cell.b ? boldFont : ((cell.i ?? false) ? italicFont : font)
                    var attrs: [NSAttributedString.Key: Any] = [
                        .font: useFont,
                        .foregroundColor: fgColor,
                    ]
                    if cell.u ?? false {
                        attrs[.underlineStyle] = NSUnderlineStyle.single.rawValue
                    }
                    if cell.s ?? false {
                        attrs[.strikethroughStyle] = NSUnderlineStyle.single.rawValue
                    }
                    (cell.t as NSString).draw(at: CGPoint(x: x, y: y), withAttributes: attrs)
                }
            }
        }

        if clampedOffset == 0 && snap.cursor.visible {
            let cx = padX + CGFloat(snap.cursor.col) * cellWidth
            let cy = padY + CGFloat(snap.cursor.row) * cellHeight
            ctx.setFillColor(UIColor(red: 0.18, green: 0.29, blue: 0.40, alpha: 0.45).cgColor)
            ctx.fill(CGRect(x: cx, y: cy, width: cellWidth, height: cellHeight))
        }
    }

    private func resolveColor(_ spec: SnapshotPayload.ColorSpec, fallback: UIColor) -> UIColor {
        switch spec.k {
        case "rgb":
            return UIColor(
                red: CGFloat(spec.r ?? 0) / 255.0,
                green: CGFloat(spec.g ?? 0) / 255.0,
                blue: CGFloat(spec.b ?? 0) / 255.0,
                alpha: 1.0
            )
        case "idx":
            let idx = max(0, min(255, spec.i ?? 0))
            if idx < 16 {
                return Self.ansi16[idx]
            }
            if idx < 232 {
                let n = idx - 16
                let r = n / 36
                let g = (n / 6) % 6
                let b = n % 6
                let conv = { (v: Int) -> CGFloat in v == 0 ? 0.0 : CGFloat(55 + v * 40) / 255.0 }
                return UIColor(red: conv(r), green: conv(g), blue: conv(b), alpha: 1.0)
            }
            let gray = CGFloat(8 + (idx - 232) * 10) / 255.0
            return UIColor(red: gray, green: gray, blue: gray, alpha: 1.0)
        default:
            return fallback
        }
    }
}

private final class TerminalAccessoryBar: UIView {
    weak var owner: TerminalCanvasUIView?
    private var ctrlBtn = UIButton(type: .system)
    private var altBtn = UIButton(type: .system)

    init(frame: CGRect, owner: TerminalCanvasUIView) {
        self.owner = owner
        super.init(frame: frame)
        backgroundColor = UIColor.secondarySystemBackground

        let stack = UIStackView()
        stack.axis = .horizontal
        stack.distribution = .fillEqually
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 8),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -8),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 5),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -5),
        ])

        let items: [(String, Int32)] = [("Esc", 4), ("Tab", 2), ("↑", 5), ("↓", 6), ("←", 7), ("→", 8)]
        for (title, code) in items {
            let b = UIButton(type: .system)
            b.setTitle(title, for: .normal)
            b.titleLabel?.font = .monospacedSystemFont(ofSize: 13, weight: .medium)
            b.backgroundColor = .systemBackground
            b.layer.cornerRadius = 6
            b.tag = Int(code)
            b.addTarget(self, action: #selector(keyTapped(_:)), for: .touchUpInside)
            stack.addArrangedSubview(b)
        }

        ctrlBtn.setTitle("Ctrl", for: .normal)
        ctrlBtn.titleLabel?.font = .monospacedSystemFont(ofSize: 12, weight: .medium)
        ctrlBtn.backgroundColor = .systemBackground
        ctrlBtn.layer.cornerRadius = 6
        ctrlBtn.addTarget(self, action: #selector(toggleCtrl), for: .touchUpInside)
        stack.addArrangedSubview(ctrlBtn)

        altBtn.setTitle("Alt", for: .normal)
        altBtn.titleLabel?.font = .monospacedSystemFont(ofSize: 12, weight: .medium)
        altBtn.backgroundColor = .systemBackground
        altBtn.layer.cornerRadius = 6
        altBtn.addTarget(self, action: #selector(toggleAlt), for: .touchUpInside)
        stack.addArrangedSubview(altBtn)

        let pasteBtn = UIButton(type: .system)
        pasteBtn.setTitle("粘贴", for: .normal)
        pasteBtn.titleLabel?.font = .systemFont(ofSize: 12, weight: .medium)
        pasteBtn.backgroundColor = .systemBackground
        pasteBtn.layer.cornerRadius = 6
        pasteBtn.addTarget(self, action: #selector(pasteTapped), for: .touchUpInside)
        stack.addArrangedSubview(pasteBtn)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func updateCtrlState(_ active: Bool) {
        ctrlBtn.backgroundColor = active ? UIColor(red: 0.18, green: 0.29, blue: 0.40, alpha: 0.2) : .systemBackground
    }

    func updateAltState(_ active: Bool) {
        altBtn.backgroundColor = active ? UIColor(red: 0.18, green: 0.29, blue: 0.40, alpha: 0.2) : .systemBackground
    }

    @objc private func keyTapped(_ sender: UIButton) { owner?.sendSpecialKey(Int32(sender.tag)) }
    @objc private func toggleCtrl() { owner?.ctrlSticky.toggle() }
    @objc private func toggleAlt() { owner?.altSticky.toggle() }
    @objc private func pasteTapped() {
        if let str = UIPasteboard.general.string {
            if owner?.currentBracketedPaste == true {
                let sanitized = str.replacingOccurrences(of: "\u{1B}[201~", with: "")
                owner?.session?.sendUTF8("\u{1B}[200~\(sanitized)\u{1B}[201~")
            } else {
                let crText = str.replacingOccurrences(of: "\r\n", with: "\r")
                    .replacingOccurrences(of: "\n", with: "\r")
                owner?.session?.sendUTF8(crText)
            }
        }
    }
}

struct TerminalCanvasRepresentable: UIViewRepresentable {
    let session: TerminalSessionModel
    let damageTick: UInt64

    func makeUIView(context: Context) -> TerminalCanvasUIView {
        let view = TerminalCanvasUIView()
        view.session = session
        return view
    }

    func updateUIView(_ uiView: TerminalCanvasUIView, context: Context) {
        uiView.session = session
        _ = damageTick
        uiView.setNeedsDisplay()
    }
}

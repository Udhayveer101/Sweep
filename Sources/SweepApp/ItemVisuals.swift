import SwiftUI
import AppKit
import SweepCore

/// Who an item belongs to, resolved from the owning bundle ID, plus the icon to show for it.
/// Falls back to the Finder icon of the file itself, so every row has a recognisable picture.
@MainActor
enum ItemOwner {
    private static var icons: [String: NSImage] = [:]
    private static var names: [String: String?] = [:]

    private static func appURL(_ item: Item) -> URL? {
        item.owningBundleID.flatMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }
    }

    /// The app's icon, or the file's own icon for a plain file. Nil for a bare folder with no
    /// known app, where Finder's generic folder says nothing; the row shows a category symbol.
    static func icon(for item: Item) -> NSImage? {
        let key = item.owningBundleID ?? item.path
        if let hit = icons[key] { return hit }
        var isDir: ObjCBool = false
        let image: NSImage?
        if let url = appURL(item) { image = NSWorkspace.shared.icon(forFile: url.path) }
        else if FileManager.default.fileExists(atPath: item.path, isDirectory: &isDir), !isDir.boolValue {
            image = NSWorkspace.shared.icon(forFile: item.path)
        } else { image = nil }
        if let image { icons[key] = image }
        return image
    }

    /// "Safari" when the app is installed; a tidied bundle ID when it was removed; nil otherwise.
    static func appName(for item: Item) -> String? {
        guard let id = item.owningBundleID else { return nil }
        if let hit = names[id] { return hit }
        let name: String? = appURL(item).map {
            FileManager.default.displayName(atPath: $0.path).replacingOccurrences(of: ".app", with: "")
        } ?? id.split(separator: ".").last.map { String($0) }
        names[id] = name
        return name
    }
}

extension SweepCategory {
    /// Plain-language noun for one item of this kind, shown on each row.
    var kindLabel: String {
        switch self {
        case .userCaches: "App cache"
        case .userLogs: "Log files"
        case .trash: "In the Trash"
        case .developerJunk: "Build files"
        case .staleInstallers: "Old installer"
        case .appLeftovers: "Leftover from removed app"
        case .largeOldFiles: "Large, unopened"
        case .screenRecordings: "Screen capture"
        }
    }

    var symbol: String {
        switch self {
        case .userCaches: "internaldrive"
        case .userLogs: "doc.text"
        case .trash: "trash"
        case .developerJunk: "hammer"
        case .staleInstallers: "shippingbox"
        case .appLeftovers: "app.dashed"
        case .largeOldFiles: "externaldrive"
        case .screenRecordings: "camera.viewfinder"
        }
    }
}

/// Fades and lifts content in, one step after another, so the eye is led top to bottom.
/// Does nothing when the user has asked for reduced motion.
struct Reveal: ViewModifier {
    let order: Int
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = false

    func body(content: Content) -> some View {
        content
            .opacity(shown || reduceMotion ? 1 : 0)
            .offset(y: shown || reduceMotion ? 0 : 10)
            .onAppear {
                withAnimation(.smooth(duration: 0.45).delay(0.07 * Double(order))) { shown = true }
            }
    }
}

extension View {
    func reveal(_ order: Int) -> some View { modifier(Reveal(order: order)) }
}

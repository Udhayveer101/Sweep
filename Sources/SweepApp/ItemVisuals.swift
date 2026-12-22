import SwiftUI
import AppKit
import QuickLookThumbnailing
import UniformTypeIdentifiers
import SweepCore

/// The picture and name for one row.
struct RowVisual: Sendable {
    var appName: String?
    var icon: NSImage?
    var removedApp = false
}

/// Loads them off the main actor: asking Launch Services and Finder for two thousand rows would
/// stall scrolling.
enum ItemOwner {
    private final class Entry: Sendable {
        let visual: RowVisual
        init(_ visual: RowVisual) { self.visual = visual }
    }
    // NSCache is thread-safe and lets go under memory pressure.
    nonisolated(unsafe) private static let cache = NSCache<NSString, Entry>()

    /// `policy` decides whether a thumbnail may be made. `flagged` rows get no picture at all
    /// from the file or its app, which would look like a sign that it can be trusted.
    static func visual(for item: Item, policy: PreviewPolicy, flagged: Bool) async -> RowVisual {
        if flagged { return RowVisual() }
        let previewable = policy.allows(item.path, risk: item.risk)
        let key = "\(item.path)|\(previewable)" as NSString
        if let hit = cache.object(forKey: key) { return hit.visual }
        let visual = await Task.detached(priority: .utility) { await load(item, previewable: previewable) }.value
        cache.setObject(Entry(visual), forKey: key)
        return visual
    }

    private static func load(_ item: Item, previewable: Bool) async -> RowVisual {
        var isDirectory: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: item.path, isDirectory: &isDirectory)
        let appURL = item.owningBundleID.flatMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }
        var visual = RowVisual()
        switch IconChoice.choose(category: item.category, attribution: item.attribution,
                                 bundleID: item.owningBundleID, isDirectory: isDirectory.boolValue,
                                 appInstalled: appURL != nil) {
        case .app:
            if let appURL {
                visual.icon = NSWorkspace.shared.icon(forFile: appURL.path)
                visual.appName = FileManager.default.displayName(atPath: appURL.path)
                    .replacingOccurrences(of: ".app", with: "")
            }
        case .removedApp:
            visual.icon = NSWorkspace.shared.icon(for: .applicationBundle)
            visual.appName = item.owningBundleID?.split(separator: ".").last.map(String.init)
            visual.removedApp = true
        case .folder:
            if exists { visual.icon = NSWorkspace.shared.icon(for: .folder) }
        case .file:
            guard exists else { break }
            let type = UTType(filenameExtension: (item.path as NSString).pathExtension) ?? .data
            // A cloud-only file gets its type's icon: anything more would mean reading it.
            visual.icon = FS.meta(item.path)?.isCloudOnly == false
                ? NSWorkspace.shared.icon(forFile: item.path) : NSWorkspace.shared.icon(for: type)
            if previewable, type.conforms(to: .image) || type.conforms(to: .movie) {
                let request = QLThumbnailGenerator.Request(
                    fileAt: URL(fileURLWithPath: item.path), size: CGSize(width: 36, height: 36),
                    scale: 2, representationTypes: .thumbnail)
                if let made = try? await QLThumbnailGenerator.shared.generateBestRepresentation(for: request) {
                    visual.icon = made.nsImage
                }
            }
        }
        return visual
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

import Foundation

/// Places outside the home folder a scan may look at. Tests give fixtures.
public struct OutsideRoots: Sendable {
    /// `/Library/Developer/CoreSimulator`.
    public var simulators: String?
    public init(simulators: String? = nil) {
        self.simulators = simulators
    }
    public static let system = OutsideRoots(simulators: "/Library/Developer/CoreSimulator")
}

extension Item {
    /// For what the plan offers but never ticks.
    func forReview(_ why: String) -> Item {
        with(risk: max(risk, .review), rationale: [Rationale(rule: "Your call", detail: why)] + rationale,
             autoSelected: false)
    }
}

extension ScanContext {
    func offerForReview(_ path: String, category: SweepCategory, name: String, why: String,
                        owner: String? = nil, attribution: Attribution = .pathConvention,
                        into result: inout CategoryResult) {
        guard FS.exists(path),
              let item = makeItem(path: path, category: category, displayName: name,
                                  attribution: attribution, owningBundleID: owner, into: &result)
        else { return }
        result.items.append(item.forReview(why))
    }

    /// True when the app, or one an extension belongs to, is open.
    func isRunning(_ bundleID: String) -> Bool {
        runningApps.bundleIDs.contains { bundleID == $0 || bundleID.hasPrefix($0 + ".") }
    }
}

// MARK: - App caches inside containers and Electron profiles

extension CacheScanner {
    static let electronCaches = ["Cache", "Code Cache", "GPUCache",
                                 "Service Worker/CacheStorage", "Service Worker/ScriptCache"]

    func containerCaches(_ ctx: ScanContext, into result: inout CategoryResult) {
        for entry in ctx.rootChildren(ctx.path("Library/Containers"), into: &result) {
            if Task.isCancelled { return }
            let name = (entry as NSString).lastPathComponent
            let identity = ContainerMetadata.owningBundleID(ofContainerAt: entry) ?? name
            guard !name.hasPrefix("."), !isApples(name), !isApples(identity),
                  InstalledApps.looksLikeBundleID(identity),
                  ctx.installed.owner(of: identity) == .installed, !ctx.isRunning(identity) else { continue }
            ctx.offerForReview(entry + "/Data/Library/Caches", category: category, name: "\(identity) cache",
                               why: "A cache inside this app's container. Sweep has not checked that the app rebuilds it.",
                               owner: identity, attribution: .exactBundleID, into: &result)
        }
    }

    /// `Application Support/Slack` carries no bundle identifier, so the folder is matched to an
    /// installed Electron app by the app's own names.
    func electronCaches(_ ctx: ScanContext, into result: inout CategoryResult) {
        var owners: [String: [String]] = [:]
        var open = Set<String>()
        for app in ctx.installed.appPaths
        where FS.exists(app + "/Contents/Frameworks/Electron Framework.framework") {
            guard let data = FileManager.default.contents(atPath: app + "/Contents/Info.plist"),
                  let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let id = info["CFBundleIdentifier"] as? String, !id.hasPrefix("com.apple.") else { continue }
            let names = [((app as NSString).lastPathComponent as NSString).deletingPathExtension,
                         info["CFBundleName"] as? String, info["CFBundleDisplayName"] as? String]
            let running = ctx.isRunning(id) || ctx.runningApps.bundlePaths.contains { FS.normalize($0) == FS.normalize(app) }
            for name in Set(names.compactMap { $0?.lowercased() }) {
                owners[name, default: []].append(id)
                if running { open.insert(name) }
            }
        }
        guard !owners.isEmpty else { return }
        for entry in ctx.rootChildren(ctx.path("Library/Application Support"), into: &result) {
            if Task.isCancelled { return }
            let folder = (entry as NSString).lastPathComponent
            guard let id = owners[folder.lowercased()]?.first, !open.contains(folder.lowercased()) else { continue }
            for cache in Self.electronCaches {
                ctx.offerForReview(entry + "/" + cache, category: category, name: "\(folder): \(cache)",
                                   why: "A cache inside this app's profile. Sweep has not checked that the app rebuilds it.",
                                   owner: id, into: &result)
            }
        }
    }
}

// MARK: - Developer and model caches

extension DeveloperJunkScanner {
    /// Large and mostly downloadable again, but slow or impossible to get back: never ticked.
    static let reviewLocations: [(relative: String, label: String, expandChildren: Bool, why: String)] = {
        let download = "Downloaded again the next time it is needed, if it is still published."
        let symbols = "Debug symbols copied from a device. Xcode copies them again only when that device connects."
        let model = "A downloaded model. Getting it back means downloading it again, if it is still published."
        return [
            ("Library/Developer/Xcode/iOS DeviceSupport", "iOS device support", true, symbols),
            ("Library/Developer/Xcode/Archives", "Xcode archives", true,
             "Builds you archived, with the symbols that read their crash reports. Nothing can recreate them."),
            ("Library/Developer/Xcode/DocumentationCache", "Xcode documentation cache", false, download),
            (".gradle/wrapper/dists", "Gradle versions", false, download),
            (".m2/repository", "Maven repository", false, "Can hold builds of your own that nothing can download."),
            ("Library/Caches/go-build", "Go build cache", false, "Go rebuilds it, which takes a while."),
            (".bun/install/cache", "Bun cache", false, download),
            ("Library/pnpm/store", "pnpm store", false, download),
            (".pnpm-store", "pnpm store", false, download),
            ("Library/Caches/ms-playwright", "Playwright browsers", false, download),
            (".cache/huggingface/hub", "Hugging Face", true, model),
            (".cache/huggingface/datasets", "Hugging Face datasets", false, download),
            (".cache/torch", "Torch models", false, model),
            (".cache/uv", "uv cache", false, download),
            ("miniconda3/pkgs", "Conda packages", false, download),
            ("anaconda3/pkgs", "Conda packages", false, download),
            ("miniforge3/pkgs", "Conda packages", false, download),
            (".ollama/models", "Ollama models", false, model),
        ]
    }()

    func reviewCaches(_ ctx: ScanContext, into result: inout CategoryResult) {
        for loc in Self.reviewLocations {
            if Task.isCancelled { return }
            let root = ctx.path(loc.relative)
            guard FS.exists(root) else { continue }
            if loc.expandChildren {
                for entry in ctx.rootChildren(root, into: &result) {
                    let name = (entry as NSString).lastPathComponent
                    if name.hasPrefix(".") { continue }
                    ctx.offerForReview(entry, category: category, name: "\(loc.label): \(name)",
                                       why: loc.why, into: &result)
                }
            } else {
                ctx.offerForReview(root, category: category, name: loc.label, why: loc.why, into: &result)
            }
        }
    }

    /// Simulator devices whose system version is no longer installed. Read from plists:
    /// `xcrun simctl` can open the Command Line Tools installer.
    func unavailableSimulators(_ ctx: ScanContext, into result: inout CategoryResult) {
        let installed = Self.installedRuntimes(ctx)
        // Finding none means Sweep cannot tell, not that every device is unavailable.
        guard !installed.isEmpty else { return }
        let devices = ctx.path("Library/Developer/CoreSimulator/Devices")
        guard FS.exists(devices) else { return }
        for device in ctx.rootChildren(devices, into: &result) {
            guard let info = Self.plist(device + "/device.plist"),
                  let runtime = info["runtime"] as? String, !installed.contains(runtime) else { continue }
            let version = runtime.split(separator: ".").last.map(String.init) ?? runtime
            ctx.offerForReview(device, category: category,
                               name: "Simulator: \(info["name"] as? String ?? "device") (\(version))",
                               why: "Its system version is not installed. It still holds that simulator's apps and data.",
                               into: &result)
        }
    }

    static func installedRuntimes(_ ctx: ScanContext) -> Set<String> {
        guard let root = ctx.outside.simulators else { return [] }
        var found = Set<String>()
        let images = plist(root + "/Images/images.plist")?["images"] as? [[String: Any]] ?? []
        for image in images {
            if let id = (image["runtimeInfo"] as? [String: Any])?["bundleIdentifier"] as? String { found.insert(id) }
        }
        func list(_ dir: String) -> [String] { (try? FS.children(of: dir).get()) ?? [] }
        var folders = [root + "/Profiles/Runtimes", ctx.path("Library/Developer/CoreSimulator/Profiles/Runtimes")]
        folders += list(root + "/Volumes").map { $0 + "/Library/Developer/CoreSimulator/Profiles/Runtimes" }
        // Older Xcodes carry runtimes inside themselves.
        for app in ctx.installed.appPaths where (app as NSString).lastPathComponent.hasPrefix("Xcode") {
            folders += list(app + "/Contents/Developer/Platforms")
                .map { $0 + "/Library/Developer/CoreSimulator/Profiles/Runtimes" }
        }
        for runtime in folders.flatMap(list) {
            if let id = plist(runtime + "/Contents/Info.plist")?["CFBundleIdentifier"] as? String { found.insert(id) }
        }
        return found
    }

    private static func plist(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }
}

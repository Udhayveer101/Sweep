import Foundation

/// Places outside the home folder a scan may look at. Tests give fixtures.
public struct OutsideRoots: Sendable {
    /// `/Library/Developer/CoreSimulator`.
    public var simulators: String?
    /// The per-user `$TMPDIR`.
    public var temporary: String?
    /// `/Users/Shared`.
    public var shared: String?
    public var soundLibraries: [String]
    public init(simulators: String? = nil, temporary: String? = nil, shared: String? = nil,
                soundLibraries: [String] = []) {
        self.simulators = simulators
        self.temporary = temporary
        self.shared = shared
        self.soundLibraries = soundLibraries
    }
    public static let system = OutsideRoots(
        simulators: "/Library/Developer/CoreSimulator",
        temporary: FS.normalize(NSTemporaryDirectory()),
        shared: "/Users/Shared",
        soundLibraries: ["/Library/Application Support/GarageBand", "/Library/Application Support/Logic",
                         "/Library/Audio/Apple Loops"])
}

extension Item {
    /// The same row, turned into one Sweep will not remove.
    func shownOnly(_ how: String) -> Item {
        Item(id: id, category: category, path: path, displayName: displayName, bytes: bytes, modified: modified,
             fileCount: fileCount, risk: .unknown, confidence: confidence, evidence: evidence,
             rationale: [Rationale(rule: "Shown only", detail: how)] + rationale,
             owningBundleID: owningBundleID, attribution: attribution, measured: measured, displayOnly: true)
    }

    /// For what the plan offers but never ticks.
    func forReview(_ why: String) -> Item {
        with(risk: max(risk, .review), rationale: [Rationale(rule: "Your call", detail: why)] + rationale,
             autoSelected: false)
    }
}

extension CategoryResult {
    mutating func add(_ other: CategoryResult) {
        items += other.items
        skipped += other.skipped
        unreadableRoots += other.unreadableRoots
        hiddenCount += other.hiddenCount
        hiddenBytes += other.hiddenBytes
        leftOut += other.leftOut
    }
}

extension ScanContext {
    func offerForReview(_ path: String, category: SweepCategory, name: String, why: String,
                        owner: String? = nil, attribution: Attribution = .pathConvention,
                        notes: [Rationale] = [], unlessHolding: (@Sendable (String) -> Bool)? = nil,
                        into result: inout CategoryResult) {
        var capped = limits
        capped.maxSeconds = 3
        // What must not be inside is only ruled out by seeing all of it.
        if unlessHolding != nil { capped.maxDepth = 64 }
        guard FS.exists(path),
              let item = makeItem(path: path, category: category, displayName: name, attribution: attribution,
                                  owningBundleID: owner, limits: capped, unlessHolding: unlessHolding, into: &result)
        else { return }
        // The executor refuses a tree that was only partly measured, so do not offer it.
        let partial = item.measured?.incomplete == .timedOut || item.measured?.incomplete == .tooManyFiles
            || (unlessHolding != nil && item.measured?.incomplete != nil)
        let row = partial
            ? item.shownOnly("Too big to measure in full, so the size is a minimum. Clear it with the tool that made it. \(why)")
            : item.forReview(why)
        result.items.append(row.with(risk: row.risk, rationale: notes + row.rationale, autoSelected: false))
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
                  ctx.installed.owner(of: identity) == .installed else { continue }
            if ctx.isRunning(identity) {
                let cache = entry + "/Data/Library/Caches"
                if FS.exists(cache) {
                    ctx.withhold(cache, .inUse, app: ctx.runningName(identity), into: &result)
                }
                continue
            }
            ctx.offerForReview(entry + "/Data/Library/Caches", category: category, name: "\(identity) cache",
                               why: "A cache inside this app's container. Sweep has not checked that the app rebuilds it.",
                               owner: identity, attribution: .exactBundleID, into: &result)
        }
    }

    /// `Application Support/Slack` carries no bundle identifier, so the folder is matched to an
    /// installed Electron app by the app's own names.
    func electronCaches(_ ctx: ScanContext, into result: inout CategoryResult) {
        var owners: [String: [String]] = [:]
        var open: [String: String] = [:]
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
                if running { open[name] = id }
            }
        }
        guard !owners.isEmpty else { return }
        for entry in ctx.rootChildren(ctx.path("Library/Application Support"), into: &result) {
            if Task.isCancelled { return }
            let folder = (entry as NSString).lastPathComponent
            guard let id = owners[folder.lowercased()]?.first else { continue }
            if let running = open[folder.lowercased()] {
                for cache in Self.electronCaches where FS.exists(entry + "/" + cache) {
                    ctx.withhold(entry + "/" + cache, .inUse, app: ctx.runningName(running), into: &result)
                }
                continue
            }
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
            (".android/avd", "Android virtual devices", false, "Each holds that device's apps and data."),
            ("Library/Android/sdk/system-images", "Android system images", false, download),
            ("go/pkg/mod", "Go modules", false, download),
            (".rustup/toolchains", "Rust toolchain", true, download),
            (".nvm/versions/node", "Node.js", true, "Also removes what was installed globally for this version."),
            (".pyenv/versions", "Python", true, "Also removes the packages installed into this version."),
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

    func reviewOnly(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        reviewCaches(ctx, into: &result)
        unavailableSimulators(ctx, into: &result)
        largeStores(ctx, into: &result)
        return result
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

// MARK: - Device firmware

extension InstallerScanner {
    /// `iPhone15,2_17.1_21B74_Restore.ipsw`. Read from the end, because the device part may itself
    /// hold underscores (`iPhone_4.7_P3_...`). Nil for any other shape.
    static func firmware(_ name: String) -> (model: String, version: String)? {
        var parts = name.split(separator: "_").map(String.init)
        guard parts.count >= 4, parts.removeLast().lowercased() == "restore.ipsw" else { return nil }
        let build = parts.removeLast(), version = parts.removeLast()
        guard version.contains("."), version.allSatisfy({ $0.isNumber || $0 == "." }) else { return nil }
        return (parts.joined(separator: "_"), "\(version) \(build)")
    }

    func firmwareFiles(_ ctx: ScanContext, into result: inout CategoryResult) {
        let files = ["iPhone", "iPad", "iPod"]
            .flatMap { ctx.rootChildren(ctx.path("Library/iTunes/\($0) Software Updates"), into: &result) }
            .filter { ($0 as NSString).pathExtension.lowercased() == "ipsw" }
        var newest: [String: String] = [:]
        for case let found? in files.map({ Self.firmware(($0 as NSString).lastPathComponent) }) {
            if newest[found.model].map({ found.version.compare($0, options: .numeric) == .orderedDescending }) ?? true {
                newest[found.model] = found.version
            }
        }
        for file in files {
            if Task.isCancelled { return }
            guard let item = ctx.makeItem(path: file, category: category, into: &result),
                  let evidence = item.evidence else { continue }
            let found = Self.firmware(item.displayName)
            // The newest version seen for this model is some other file's.
            let superseded = found != nil && newest[found!.model] != found!.version
            guard ctx.safety.firmwareMayBeSelected(path: file, superseded: superseded,
                                                   evidence: evidence, now: ctx.now) else {
                result.items.append(item.forReview("Device firmware. A restore would download it again."))
                continue
            }
            let why = Rationale(rule: superseded ? "Superseded firmware" : "Old firmware",
                                detail: superseded
                                    ? "A newer version for the same device sits beside it."
                                    : "Device firmware that has not changed in a month. A restore downloads the current one.")
            result.items.append(item.with(risk: .safe, rationale: [why] + evidence.statements(now: ctx.now, category: category),
                                          autoSelected: false))
        }
    }
}

// MARK: - Shown, never removed

extension ScanContext {
    /// A size and where to deal with it. Not selectable, and the executor refuses it.
    func showOnly(_ path: String, category: SweepCategory, name: String, how: String,
                  into result: inout CategoryResult) {
        guard let meta = FS.meta(path), meta.isDirectory, safety.pathRefusal(of: path) != .userProtected,
              !(FS.isDescendant(path, of: home) && FS.containsSymlink(path, upTo: home)) else { return }
        // A rough size is enough here, so the time is capped.
        var capped = limits
        capped.maxSeconds = 2
        let walk = FS.aggregate(path, limits: capped, watch: safety.contentsWatch)
        // Outside home, something unreadable is another account's or root's: no permission would help.
        if FS.isDescendant(path, of: home) { result.skipped.append(contentsOf: walk.skipped) }
        guard walk.bytes > 0 else { return }
        let size = walk.truncated ? [Rationale(rule: "At least this big", detail: "Sweep stopped measuring part way.")] : []
        result.items.append(Item(
            category: category, path: path, displayName: name, bytes: walk.bytes,
            modified: walk.newestModification, fileCount: max(walk.fileCount, 1), risk: .unknown,
            confidence: .none, rationale: [Rationale(rule: "Shown only", detail: how)] + size,
            displayOnly: true))
    }
}

extension LargeFileScanner {
    /// The chat database points at these files, so only the app may remove them.
    func chatMedia(_ ctx: ScanContext, into result: inout CategoryResult) {
        let containers = ctx.path("Library/Group Containers")
        for (group, name) in [("group.net.whatsapp.WhatsApp.shared", "WhatsApp media"),
                              ("group.net.whatsapp.WhatsAppSMB.shared", "WhatsApp Business media")] {
            ctx.showOnly("\(containers)/\(group)/Message/Media", category: category, name: name,
                         how: "Clear it inside WhatsApp: Settings, Storage and data, Manage storage.",
                         into: &result)
        }
        func list(_ dir: String) -> [String] { (try? FS.children(of: dir).get()) ?? [] }
        // `stable` or `appstore`, then one folder per account.
        let accounts = list(containers + "/6N38VWS5BX.ru.keepcoder.Telegram").flatMap(list)
            .filter { ($0 as NSString).lastPathComponent.hasPrefix("account-") }
        for (index, account) in accounts.enumerated() {
            ctx.showOnly(account + "/postbox/media", category: category,
                         name: accounts.count > 1 ? "Telegram media (account \(index + 1))" : "Telegram media",
                         how: "Clear it inside Telegram: Settings, Data and Storage, Storage Usage.",
                         into: &result)
        }
    }
}

extension CacheScanner {
    /// Office shares one cache between its apps. Offered unticked, and only while all are closed.
    func officeSharedCache(_ ctx: ScanContext, into result: inout CategoryResult) {
        let name = "Microsoft Office shared cache"
        for rule in GroupContainerRule.officeCaches {
            let path = ctx.path("Library/Group Containers/\(rule.group)/\(rule.subfolder)")
            guard FS.exists(path) else { continue }
            if let running = rule.ownerBundleIDs.sorted().first(where: ctx.runningApps.bundleIDs.contains) {
                ctx.withhold(path, .inUse, app: ctx.runningName(running), into: &result)
            } else if let item = ctx.ruledCache(path, rule: rule, name: name) {
                result.items.append(item)
            } else {
                // Not readable or not safe to move: say it is there and leave it to the user.
                ctx.showOnly(path, category: category, name: name,
                             how: "Office's own cache. Remove it in Finder with every Office app closed.",
                             into: &result)
            }
        }
    }
}

extension ScanContext {
    /// A review row for a folder a Group Containers rule allows, or nil unless all of it was seen.
    func ruledCache(_ path: String, rule: GroupContainerRule, name: String) -> Item? {
        guard let meta = FS.meta(path), meta.isDirectory, mayOffer(meta),
              safety.groupContainerEligibility(of: path, allowList: [rule], runningApps: runningApps) == nil
        else { return nil }
        let walk = FS.aggregate(path, limits: limits, watch: safety.contentsWatch(for: .userCaches))
        guard walk.bytes > 0, walk.incomplete == nil, walk.protectedInside == nil,
              walk.skipped.isEmpty, !walk.containsLocked else { return nil }
        let evidence = metadata.evidence(for: path, treeModified: walk.newestModification, isRunning: false)
        let why = Rationale(rule: "Your call",
                            detail: "Office's own cache, which its apps build again. Quit them all first.")
        return Item(category: .userCaches, path: path, displayName: name, bytes: walk.bytes,
                    modified: walk.newestModification, fileCount: max(walk.fileCount, 1), risk: .review,
                    confidence: evidence.confidence(for: .userCaches), evidence: evidence,
                    rationale: [why] + evidence.statements(now: now, category: .userCaches),
                    autoSelected: false, measured: Item.Measurement(walk))
    }
}

extension DeveloperJunkScanner {
    func largeStores(_ ctx: ScanContext, into result: inout CategoryResult) {
        if let path = ctx.outside.temporary {
            ctx.showOnly(path, category: category, name: "Temporary files",
                         how: "Apps are using some of these. macOS clears them itself, and a restart clears more.",
                         into: &result)
        }
        if let path = ctx.outside.simulators {
            ctx.showOnly(path, category: category, name: "Simulator runtimes",
                         how: "Remove them in Xcode: Settings, Components.", into: &result)
        }
        // A removed Docker's data is for the leftover scanner.
        if ctx.installed.owner(of: "com.docker.docker") == .installed {
            ctx.showOnly(ctx.path("Library/Containers/com.docker.docker/Data"), category: category, name: "Docker data",
                         how: "Images, containers and volumes. Clean it in Docker Desktop or with docker system prune.",
                         into: &result)
        }
    }
}

extension LargeFileScanner {
    func sharedStores(_ ctx: ScanContext, into result: inout CategoryResult) {
        if let path = ctx.outside.shared {
            ctx.showOnly(path, category: category, name: "Shared folder",
                         how: "Used by every account on this Mac. Look in Finder; Relocated Items are files a macOS update moved aside.",
                         into: &result)
        }
        for path in ctx.outside.soundLibraries {
            ctx.showOnly(path, category: category, name: "Sound library: \((path as NSString).lastPathComponent)",
                         how: "Remove sounds in GarageBand or Logic, with the Sound Library Manager.", into: &result)
        }
    }
}

// MARK: - Broken startup items

extension LeftoverScanner {
    /// Launch agents in home whose program is gone. Always for review.
    func brokenStartupItems(_ ctx: ScanContext, into result: inout CategoryResult) {
        let agents = ctx.path("Library/LaunchAgents")
        guard FS.exists(agents) else { return }
        for entry in ctx.rootChildren(agents, into: &result) {
            let file = (entry as NSString).lastPathComponent
            guard file.hasSuffix(".plist"), !file.hasPrefix("com.apple."), !file.hasPrefix("com.sweep."),
                  let data = FileManager.default.contents(atPath: entry),
                  let info = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
                  let program = info["Program"] as? String ?? (info["ProgramArguments"] as? [String])?.first,
                  Self.isMissing(program) else { continue }
            let label = info["Label"] as? String ?? String(file.dropLast(6))
            if let item = ctx.makeItem(path: entry, category: category, displayName: "\(label) (program missing)",
                                       attribution: .pathConvention, into: &result) {
                result.items.append(item.forReview("It starts \(program), which is not there."))
            }
        }
    }

    /// True only when macOS says there is no such file. A bare name is found through `PATH`, and a
    /// program on a disk that is not connected is not missing.
    static func isMissing(_ program: String) -> Bool {
        guard program.hasPrefix("/") else { return false }
        let parts = FS.lexical(program).split(separator: "/")
        if parts.count > 1, parts[0].lowercased() == "volumes", !FS.exists("/Volumes/\(parts[1])") { return false }
        var st = stat()
        guard stat(program, &st) != 0, errno == ENOENT || errno == ENOTDIR else { return false }
        // A link that leads nowhere may lead to a disk that is not connected.
        var current = ""
        for part in parts {
            current += "/" + part
            if FS.isSymlink(current), stat(current, &st) != 0 { return false }
        }
        return true
    }
}

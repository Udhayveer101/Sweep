import Foundation

/// The lists the Protection sheet shows beside a result: what starts by itself, whether updates
/// install themselves, and what XProtect Remediator has logged. None of them is a verdict, and
/// whatever cannot be read says so.
public struct ProtectionLists: Sendable, Equatable {
    public struct StartsItself: Sendable, Equatable, Identifiable {
        public var id: String
        public let name: String
        public let how: String
        public let path: String
    }

    public let startsItself: [StartsItself]
    /// Startup locations that could not be read.
    public let unreadableStartup: Int
    public let updates: [String]
    public let remediator: String

    /// Reads this Mac. Blocks for several seconds, so call it off the main actor.
    public static func read(home: String = NSHomeDirectory()) -> ProtectionLists {
        let persistence = FS.withoutDownloading { PersistenceEnumerator(home: home).enumerate() }
        return ProtectionLists(
            persistence: persistence,
            softwareUpdate: preferences("/Library/Preferences/com.apple.SoftwareUpdate.plist"),
            appStore: preferences("/Library/Preferences/com.apple.commerce.plist"),
            log: SystemCommand.run("/usr/bin/log", logArguments, timeout: 45))
    }

    init(persistence: PersistenceEnumerator.Result, softwareUpdate: [String: Any]?,
         appStore: [String: Any]?, log: CommandOutput?) {
        startsItself = persistence.entries.map {
            StartsItself(id: $0.configPath, name: $0.displayName,
                         how: $0.disabled ? "\($0.mechanism.title), switched off" : $0.mechanism.title,
                         path: $0.programPath ?? $0.configPath)
        }.sorted { ($0.name.lowercased(), $0.id) < ($1.name.lowercased(), $1.id) }
        unreadableStartup = persistence.unreadable.count
        updates = Self.updateLines(softwareUpdate: softwareUpdate, appStore: appStore)
        remediator = Self.remediatorLine(log)
    }

    private static func preferences(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }

    /// A key that is not there is not read as its default.
    static func updateLines(softwareUpdate: [String: Any]?, appStore: [String: Any]?) -> [String] {
        func line(_ name: String, _ values: [Any?]) -> String {
            let flags = values.map { $0 as? Bool }
            let word = flags.contains(false) ? "off" : flags.contains(nil) ? "could not check" : "on"
            return "\(name): \(word)"
        }
        return [
            line("Download new updates automatically", [softwareUpdate?["AutomaticDownload"]]),
            line("Install macOS updates automatically", [softwareUpdate?["AutomaticallyInstallMacOSUpdates"]]),
            line("Install security responses and system files",
                 [softwareUpdate?["CriticalUpdateInstall"], softwareUpdate?["ConfigDataInstall"]]),
            line("Update App Store apps automatically", [appStore?["AutoUpdate"]]),
        ]
    }

    static let logArguments = [
        "show", "--last", "7d", "--style", "ndjson", "--predicate",
        #"subsystem == "com.apple.XProtectFramework.PluginAPI" AND category == "XPEvent.structured""#,
    ]

    /// Statuses are counted as written: Apple does not document them, so Sweep does not say
    /// which of them are good news. Anything but "NoThreatDetected" names its scanner.
    static func remediatorLine(_ output: CommandOutput?) -> String {
        let unknown = "XProtect Remediator log: could not check."
        guard let output, output.status == 0 else { return unknown }
        var counts: [String: Int] = [:]
        var unread = 0
        for text in output.text.split(whereSeparator: \.isNewline) {
            guard let event = object(Data(text.utf8)), let message = event["eventMessage"] as? String
            else { continue }
            guard let status = object(Data(message.utf8))?["status_message"] as? String else {
                unread += 1
                continue
            }
            var label = status
            if status != "NoThreatDetected" {
                let scanner = (event["processImagePath"] as? String).map { ($0 as NSString).lastPathComponent }
                label += " from " + (scanner ?? "a scanner")
            }
            counts[label, default: 0] += 1
        }
        if counts.isEmpty {
            return unread > 0 ? unknown : "XProtect Remediator logged no scans in the last 7 days."
        }
        var parts = counts.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }
        if unread > 0 { parts.append("could not read: \(unread)") }
        return "XProtect Remediator results, last 7 days. " + parts.joined(separator: "; ") + "."
    }

    private static func object(_ data: Data) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
}

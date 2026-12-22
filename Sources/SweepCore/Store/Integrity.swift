import CryptoKit
import Foundation
import Security

/// Where Sweep keeps its secrets: the Keychain in the app, memory in tests.
public protocol KeyProvider: Sendable {
    func read(_ name: String) -> SecretRead
    /// Adds the secret. One that already exists is left alone unless `replacing`.
    @discardableResult
    func write(_ data: Data, _ name: String, replacing: Bool) -> Bool
}

public enum SecretRead: Sendable, Equatable {
    case found(Data)
    case missing
    /// There may be one, but this copy of Sweep cannot have it. Never a reason to replace it.
    case unreadable
}

/// What a signature check can say about a file or record.
public enum Seal: Sendable, Equatable {
    case verified
    /// Written before Sweep signed its files, or the signature was taken off.
    case unsigned
    /// Signed, and not by this key over these bytes.
    case wrong
    /// No key to check with.
    case noKey
}

/// Signs what Sweep stores, so that an edit made outside Sweep is noticed.
///
/// A file keeps its format; the signature sits beside it in `<name>.mac`. A failed check never
/// deletes or rewrites anything: the caller decides what to ignore or ask about. It stops casual
/// edits, not malware that can drive the app or read its Keychain items.
public struct Integrity: Sendable {
    public let keys: any KeyProvider

    public init(keys: any KeyProvider) { self.keys = keys }

    /// Nil outside the Sweep app, so tools and tests never touch the Keychain.
    public static let app: Integrity? =
        Bundle.main.bundleIdentifier == KeychainKeys.service ? Integrity(keys: KeychainKeys()) : nil

    static let keyName = "integrity-key"

    // MARK: Key

    /// The signing key, made when there is none and `create` is set.
    func key(create: Bool = false) -> SymmetricKey? {
        switch keys.read(Self.keyName) {
        case .found(let data): return SymmetricKey(data: data)
        case .unreadable: return nil
        case .missing:
            guard create else { return nil }
            let new = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            keys.write(new, Self.keyName, replacing: false)
            // Read back: another store may have made one first.
            if case .found(let data) = keys.read(Self.keyName) { return SymmetricKey(data: data) }
            return nil
        }
    }

    var keyIsUnreadable: Bool { keys.read(Self.keyName) == .unreadable }

    /// Names a key without revealing it.
    static func id(of key: SymmetricKey) -> String {
        key.withUnsafeBytes { SHA256.hash(data: $0) }.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: Threat-feed key

    static let feedKeyName = "threat-feed-key"

    /// The key the user supplied for the threat feeds. Nil when there is none, or this copy of
    /// Sweep cannot read it: ask for it again.
    public var feedKey: String? {
        guard case .found(let data) = keys.read(Self.feedKeyName),
              let key = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !key.isEmpty else { return nil }
        return key
    }

    /// True only once the Keychain gives it back. An empty string forgets it.
    @discardableResult
    public func saveFeedKey(_ key: String) -> Bool {
        let key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        // Never an empty item, which the Keychain may refuse.
        let data = Data((key.isEmpty ? "\n" : key).utf8)
        return keys.write(data, Self.feedKeyName, replacing: true) && keys.read(Self.feedKeyName) == .found(data)
    }

    // MARK: Records

    /// `purpose` keeps a signature made for one kind of file from passing as another's.
    static func tag(_ data: Data, purpose: String, key: SymmetricKey) -> String {
        var mac = HMAC<SHA256>(key: key)
        mac.update(data: Data((purpose + "\0").utf8))
        mac.update(data: data)
        return Data(mac.finalize()).base64EncodedString()
    }

    func seal(of data: Data, purpose: String, tags: [String]) -> Seal {
        guard !tags.isEmpty else { return .unsigned }
        guard let key = key() else { return .noKey }
        return tags.contains(Self.tag(data, purpose: purpose, key: key)) ? .verified : .wrong
    }

    // MARK: Files

    static func signatureURL(for url: URL) -> URL { url.appendingPathExtension("mac") }

    private static func tags(beside url: URL) -> [String] {
        guard let text = try? String(contentsOf: signatureURL(for: url), encoding: .utf8) else { return [] }
        return text.split(separator: "\n").map(String.init)
    }

    /// The bytes and what their signature says, checked on the same bytes the caller will decode.
    public func read(_ url: URL, purpose: String) -> (data: Data, seal: Seal)? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return (data, seal(of: data, purpose: purpose, tags: Self.tags(beside: url)))
    }

    /// Signs `data` as the next contents of `url`, without writing `url`. The signature of what is
    /// there now is kept too, so a crash between the two writes does not read as tampering.
    /// False when there is no key, and then nothing claims the new contents were signed.
    @discardableResult
    func sign(_ data: Data, for url: URL, purpose: String, current: Data? = nil) throws -> Bool {
        let beside = Self.signatureURL(for: url)
        guard let key = key(create: true) else {
            if FS.exists(beside.path) { try FileManager.default.removeItem(at: beside) }
            return false
        }
        var tags = [Self.tag(data, purpose: purpose, key: key)]
        if let old = current ?? (try? Data(contentsOf: url)) {
            let previous = Self.tag(old, purpose: purpose, key: key)
            if Self.tags(beside: url).contains(previous) { tags.append(previous) }
        }
        try Self.writeOwnerOnly(Data(tags.joined(separator: "\n").utf8), to: beside)
        return true
    }

    /// Writes an owner-only file and its signature.
    @discardableResult
    public func write(_ data: Data, to url: URL, purpose: String) throws -> Bool {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        let signed = try sign(data, for: url, purpose: purpose)
        try Self.writeOwnerOnly(data, to: url)
        return signed
    }

    /// An atomic write creates the replacement with the process umask, so the mode is set each time.
    static func writeOwnerOnly(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

/// The login Keychain. Items are named after this copy's designated requirement, which is what
/// macOS binds their access to: a Developer ID build keeps its items across versions, and an
/// ad-hoc rebuild looks for its own instead of prompting for another build's.
public final class KeychainKeys: KeyProvider, @unchecked Sendable {
    static let service = "com.sweep.app"

    private let lock = NSLock()
    /// One attempt per launch and name, so a refusal is never retried into a prompt loop.
    private var cache: [String: SecretRead] = [:]

    public init() {}

    private static let identity: String? = {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var requirement: SecRequirement?
        var text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text else { return nil }
        return SHA256.hash(data: Data((text as String).utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
    }()

    private static func query(_ name: String) -> [CFString: Any]? {
        identity.map { [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                        kSecAttrAccount: "\(name)@\($0)"] }
    }

    public func read(_ name: String) -> SecretRead {
        lock.lock()
        defer { lock.unlock() }
        if let known = cache[name] { return known }
        var result = SecretRead.unreadable
        if var query = Self.query(name) {
            query[kSecReturnData] = true
            var found: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &found)
            if status == errSecSuccess, let data = found as? Data { result = .found(data) }
            if status == errSecItemNotFound { result = .missing }
        }
        cache[name] = result
        return result
    }

    @discardableResult
    public func write(_ data: Data, _ name: String, replacing: Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var query = Self.query(name) else { return false }
        // Forgotten, so that the next read asks the Keychain what it really holds.
        cache[name] = nil
        query[kSecValueData] = data
        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem, replacing {
            query[kSecValueData] = nil
            status = SecItemUpdate(query as CFDictionary, [kSecValueData: data] as CFDictionary)
        }
        return status == errSecSuccess
    }
}

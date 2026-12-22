import XCTest
import CryptoKit
import Security
@testable import SweepCore

final class FeedStub: URLProtocol {
    nonisolated(unsafe) static var payload: Data?
    nonisolated(unsafe) static var status: Int = 200
    nonisolated(unsafe) static var failure: Error?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        if let error = Self.failure {
            client?.urlProtocol(self, didFailWithError: error)
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.status,
                                       httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if let payload = Self.payload { client?.urlProtocol(self, didLoad: payload) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

/// Serves a canned releases feed, so the picking rules are exercised without
/// hitting GitHub. XCTest runs these one at a time, which the static stub relies on.
final class UpdateCheckerTests: XCTestCase {

    override func setUp() {
        FeedStub.payload = nil
        FeedStub.status = 200
        FeedStub.failure = nil
    }

    private func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [FeedStub.self]
        return URLSession(configuration: config)
    }

    private func defaults() -> UserDefaults {
        let d = UserDefaults(suiteName: "update-tests-\(UUID().uuidString)")!
        return d
    }

    private func release(_ tag: String, asset: String) -> String {
        """
        {"tag_name":"\(tag)","body":"notes","draft":false,"prerelease":false,
         "assets":[{"name":"\(asset)","browser_download_url":"https://example.invalid/\(asset)"},
                   {"name":"\(asset).sha256","browser_download_url":"https://example.invalid/\(asset).sha256"}]}
        """
    }

    private func feed(_ releases: String...) {
        FeedStub.payload = "[\(releases.joined(separator: ","))]".data(using: .utf8)
    }

    func testOffersANewerRelease() async {
        feed(release("v1.4.0", asset: "Sweep-1.4.0.dmg"))
        let update = await UpdateChecker(current: "1.3.0", session: session(),
                                         defaults: defaults()).check()
        XCTAssertEqual(update?.version, "1.4.0")
        XCTAssertEqual(update?.digest.lastPathComponent, "Sweep-1.4.0.dmg.sha256")
    }

    func testSameOrOlderIsNotAnUpdate() async {
        feed(release("v1.3.0", asset: "Sweep-1.3.0.dmg"),
             release("v1.2.0", asset: "Sweep-1.2.0.dmg"))
        let update = await UpdateChecker(current: "1.3.0", session: session(),
                                         defaults: defaults()).check()
        XCTAssertNil(update)
    }

    func testIgnoresTagsThatAreNotVersions() async {
        feed(release("version-9", asset: "Sweep-9.dmg"), release("backup-v9.9.9", asset: "Sweep-9.9.9.dmg"))
        let update = await UpdateChecker(current: "1.3.0", session: session(),
                                         defaults: defaults()).check()
        XCTAssertNil(update)
    }

    func testPicksTheHighestNotTheFirst() async {
        feed(release("v1.4.0", asset: "Sweep-1.4.0.dmg"),
             release("v1.10.0", asset: "Sweep-1.10.0.dmg"),
             release("v1.5.0", asset: "Sweep-1.5.0.dmg"))
        let update = await UpdateChecker(current: "1.3.0", session: session(),
                                         defaults: defaults()).check()
        XCTAssertEqual(update?.version, "1.10.0")
    }

    func testReleaseWithoutADigestIsSkipped() async {
        FeedStub.payload = """
        [{"tag_name":"v1.4.0","body":"","draft":false,"prerelease":false,
          "assets":[{"name":"Sweep-1.4.0.dmg","browser_download_url":"https://example.invalid/x.dmg"}]}]
        """.data(using: .utf8)
        let update = await UpdateChecker(current: "1.3.0", session: session(),
                                         defaults: defaults()).check()
        XCTAssertNil(update)
    }

    func testLaterSuppressesTheOfferUntilItExpires() async throws {
        let store = defaults()
        let checker = UpdateChecker(current: "1.3.0", session: session(), defaults: store)
        feed(release("v1.4.0", asset: "Sweep-1.4.0.dmg"))
        let now = Date()
        checker.snooze(now: now)
        var update = await checker.check(now: now.addingTimeInterval(3600))
        XCTAssertNil(update, "snoozed")
        update = await checker.check(now: now.addingTimeInterval(25 * 3600))
        XCTAssertEqual(update?.version, "1.4.0", "offer comes back after 24h")
        update = try await checker.latest()
        XCTAssertEqual(update?.version, "1.4.0", "an explicit check ignores the snooze")
    }

    /// Silent on the daily check, but a check someone asked for must not claim "up to date".
    func testOfflineIsSilentUnlessAsked() async {
        FeedStub.failure = URLError(.notConnectedToInternet)
        let checker = UpdateChecker(current: "1.3.0", session: session(), defaults: defaults())
        let update = await checker.check()
        XCTAssertNil(update)
        do {
            _ = try await checker.latest()
            XCTFail("an unreadable feed is not the same as being up to date")
        } catch {}
    }

    // MARK: - Digest

    func testDigestMismatchIsRefused() async {
        let payload = Data("not the real dmg".utf8)
        FeedStub.payload = payload
        let update = UpdateChecker.Update(
            version: "1.4.0", notes: "",
            asset: URL(string: "https://example.invalid/Sweep-1.4.0.dmg")!,
            digest: URL(string: "https://example.invalid/Sweep-1.4.0.dmg.sha256")!)
        // Every request returns `payload`, so the digest body is garbage too.
        do {
            _ = try await UpdateChecker(current: "1.3.0", session: session(),
                                        defaults: defaults()).download(update)
            XCTFail("an unverified installer must never be accepted")
        } catch {
            XCTAssertEqual(error as? UpdateChecker.UpdateError, .digestMismatch)
        }
    }

    func testDigestParsing() {
        let hex = SHA256.hash(data: Data("x".utf8)).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(UpdateChecker.expectedDigest(from: Data("\(hex)  Sweep-1.4.0.dmg\n".utf8)), hex)
        XCTAssertNil(UpdateChecker.expectedDigest(from: Data("garbage\n".utf8)))
    }

    func testVersionOrdering() {
        XCTAssertTrue(UpdateChecker.isNewer("1.10.0", than: "1.9.0"))
        XCTAssertTrue(UpdateChecker.isNewer("1.4", than: "1.3.9"))
        XCTAssertFalse(UpdateChecker.isNewer("1.4.0", than: "1.4"))
        XCTAssertFalse(UpdateChecker.isNewer("1.3.0", than: "1.3.0"))
    }

    // MARK: - Replacing the running app

    private func fakeBundle(_ dir: URL, _ name: String, marker: String) throws -> URL {
        let app = dir.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        try marker.write(to: app.appendingPathComponent("marker"), atomically: true, encoding: .utf8)
        return app
    }

    private func startSwap(_ dir: URL, appLives: String = "1", ticks: Int) throws -> (bundle: URL, state: URL, swap: Process) {
        let bundle = try fakeBundle(dir, "Sweep.app", marker: "old")
        let staged = try fakeBundle(dir, UpdateChecker.stagingURL(for: bundle).lastPathComponent, marker: "new")
        let state = dir.appendingPathComponent("state")
        let app = Process()
        app.executableURL = URL(fileURLWithPath: "/bin/sleep")
        app.arguments = [appLives]
        try app.run()
        let swap = try UpdateChecker.swapAfterExit(staged: staged, version: "9.9", bundle: bundle,
                                                   pid: app.processIdentifier, opener: "/usr/bin/true",
                                                   state: state, ticks: ticks)
        return (bundle, state, swap)
    }

    private func marker(_ bundle: URL) -> String? {
        try? String(contentsOf: bundle.appendingPathComponent("marker"), encoding: .utf8)
    }

    /// The swap must wait for the old process, and once the new version has
    /// confirmed it started, leave exactly one bundle holding the new contents.
    func testSwapReplacesTheBundleOnceTheAppExits() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let (bundle, state, swap) = try startSwap(dir, ticks: 50)
        usleep(300_000)
        XCTAssertEqual(marker(bundle), "old", "swapped while the app was still running")
        while marker(bundle) != "new", swap.isRunning { usleep(50_000) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: bundle.path + ".old"),
                      "the old bundle must survive until the new one confirms")

        // What the new version does at launch.
        let outcome = UpdateChecker(current: "9.9", session: session(), defaults: defaults())
            .finishPendingUpdate(state: state)
        XCTAssertEqual(outcome, .updated("9.9"))
        swap.waitUntilExit()

        XCTAssertEqual(swap.terminationStatus, 0)
        XCTAssertEqual(marker(bundle), "new")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted(),
                       ["Sweep.app", "state"])
    }

    /// A new version that never confirms is taken out again, and the restored
    /// one reports it and stops offering that release unprompted.
    func testSwapRollsBackWhenTheNewVersionNeverStarts() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let (bundle, state, swap) = try startSwap(dir, appLives: "0.2", ticks: 3)
        swap.waitUntilExit()

        XCTAssertEqual(marker(bundle), "old")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted(),
                       ["Sweep.app", "state"])
        let store = defaults()
        let old = UpdateChecker(current: "1.3.0", session: session(), defaults: store)
        guard case .failed(let version, let reason)? = old.finishPendingUpdate(state: state) else {
            return XCTFail("the restored version must learn the update failed")
        }
        XCTAssertEqual(version, "9.9")
        XCTAssertTrue(reason.contains("did not start"), reason)
        XCTAssertNil(old.finishPendingUpdate(state: state), "reported once")

        // No loop: the failed release is not offered again by the daily check.
        store.set("1.4.0", forKey: UpdateChecker.failedVersionKey)
        feed(release("v1.4.0", asset: "Sweep-1.4.0.dmg"))
        let quiet = await old.check()
        XCTAssertNil(quiet)
        let asked = try await old.latest()
        XCTAssertEqual(asked?.version, "1.4.0")
    }

    /// A copy that cannot write its own folder falls back to the DMG rather
    /// than failing: `stage` answers nil before it touches the image.
    func testStageDeclinesWhereItCannotWrite() throws {
        let checker = UpdateChecker(current: "1.0.0", session: session(), defaults: defaults())
        let dmg = URL(fileURLWithPath: "/nonexistent.dmg")
        XCTAssertNil(try checker.stage(dmg, replacing: URL(fileURLWithPath: "/System/Applications/Mail.app")))
        XCTAssertNil(try checker.stage(dmg, replacing: URL(fileURLWithPath:
            "/private/var/folders/x/AppTranslocation/y/d/Sweep.app")))
    }

    /// The same team signs other apps; none of them may replace Sweep.
    func testAnotherAppIsNotAccepted() {
        XCTAssertFalse(UpdateChecker.signedByUs(URL(fileURLWithPath: "/System/Applications/Mail.app")))
    }

    // MARK: - What may be installed

    /// An app-shaped folder with a real executable, so `codesign` can seal it.
    private func appBundle(_ dir: URL, version: String = "1.4.0",
                           identifier: String = "com.sweep.app") throws -> URL {
        let app = dir.appendingPathComponent("\(UUID().uuidString).app")
        let contents = app.appendingPathComponent("Contents")
        for folder in ["MacOS", "Resources"] {
            try FileManager.default.createDirectory(at: contents.appendingPathComponent(folder),
                                                    withIntermediateDirectories: true)
        }
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"),
                                         to: contents.appendingPathComponent("MacOS/Sweep"))
        try "as signed".write(to: contents.appendingPathComponent("Resources/data"),
                              atomically: true, encoding: .utf8)
        try NSDictionary(dictionary: ["CFBundleIdentifier": identifier, "CFBundleExecutable": "Sweep",
                                      "CFBundleShortVersionString": version])
            .write(to: contents.appendingPathComponent("Info.plist"))
        return app
    }

    @discardableResult
    private func tool(_ path: String, _ arguments: [String]) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    }

    private func adHocSign(_ app: URL) throws {
        XCTAssertEqual(try tool("/usr/bin/codesign",
                                ["--force", "--sign", "-", "--identifier", "com.sweep.app", app.path]), 0)
    }

    private func quarantined(_ app: URL) throws -> Bool {
        try tool("/usr/bin/xattr", ["-p", "com.apple.quarantine", app.path]) == 0
    }

    private func scratch() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    /// Stands in for the two checks that need a real Developer ID signature.
    private func checker(signed: Bool = true, revoked: Bool = false) -> UpdateChecker {
        var checker = UpdateChecker(current: "1.3.0", session: session(), defaults: defaults())
        checker.signatureCheck = { _ in signed }
        checker.revocationCheck = { _ in revoked }
        return checker
    }

    /// Anchor, both Developer ID marker fields, team and identifier: a team string alone would
    /// let the team's development builds in.
    func testRequirementDemandsADeveloperIDApplicationOfOurTeam() {
        let requirement = UpdateChecker.releaseRequirement
        for part in ["identifier \"com.sweep.app\"", "anchor apple generic",
                     "certificate 1[field.1.2.840.113635.100.6.2.6]",
                     "certificate leaf[field.1.2.840.113635.100.6.1.13]",
                     "certificate leaf[subject.OU] = \"P66SB4MX92\""] {
            XCTAssertTrue(requirement.contains(part), part)
        }
        XCTAssertFalse(requirement.contains(" or "))
        var compiled: SecRequirement?
        XCTAssertEqual(SecRequirementCreateWithString(requirement as CFString, [], &compiled), errSecSuccess)
    }

    func testAnAdHocBuildIsRefused() throws {
        let app = try appBundle(try scratch())
        try adHocSign(app)
        XCTAssertFalse(UpdateChecker.signedByUs(app))
    }

    /// Passes as sealed, fails once a sealed file differs.
    func testAChangedBundleIsRefused() throws {
        let app = try appBundle(try scratch())
        try adHocSign(app)
        let identifierOnly = "identifier \"com.sweep.app\""
        XCTAssertTrue(UpdateChecker.signedByUs(app, requirement: identifierOnly))
        try "changed".write(to: app.appendingPathComponent("Contents/Resources/data"),
                            atomically: true, encoding: .utf8)
        XCTAssertFalse(UpdateChecker.signedByUs(app, requirement: identifierOnly))
    }

    func testAcceptedCopyLosesItsQuarantine() throws {
        let app = try appBundle(try scratch())
        try tool("/usr/bin/xattr", ["-w", "com.apple.quarantine", "0081;00000000;Sweep;", app.path])
        XCTAssertTrue(try quarantined(app))
        try checker().admit(app)
        XCTAssertFalse(try quarantined(app))
    }

    func testARefusedCopyIsRemoved() throws {
        let dir = try scratch()
        let refusals: [(String, UpdateChecker, URL)] = [
            ("signature", checker(signed: false), try appBundle(dir)),
            ("revoked", checker(revoked: true), try appBundle(dir)),
            ("bundle ID", checker(), try appBundle(dir, identifier: "com.other.app")),
            ("same version", checker(), try appBundle(dir, version: "1.3.0")),
            ("older version", checker(), try appBundle(dir, version: "1.2.0")),
            ("no Info.plist", checker(), try fakeBundle(dir, "bare.app", marker: "x")),
        ]
        for (why, checker, app) in refusals {
            XCTAssertThrowsError(try checker.admit(app), why) {
                XCTAssertEqual($0 as? UpdateChecker.UpdateError, .untrustedSignature, why)
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: app.path), why)
        }
    }

    func testDiscardStagedRemovesOnlyTheStagedCopy() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bundle = try fakeBundle(dir, "Sweep.app", marker: "old")
        _ = try fakeBundle(dir, UpdateChecker.stagingURL(for: bundle).lastPathComponent, marker: "new")
        UpdateChecker.discardStaged(for: bundle)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), ["Sweep.app"])
    }

    /// Against a real release image: `SWEEP_DMG=build/release/Sweep-X.dmg`.
    func testStagesARealRelease() throws {
        guard let path = ProcessInfo.processInfo.environment["SWEEP_DMG"] else {
            throw XCTSkip("set SWEEP_DMG to a signed release image")
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bundle = try fakeBundle(dir, "Sweep.app", marker: "old")
        let checker = UpdateChecker(current: "1.0.0", session: session(), defaults: defaults())
        let staged = try XCTUnwrap(try checker.stage(URL(fileURLWithPath: path), replacing: bundle))
        XCTAssertTrue(UpdateChecker.signedByUs(staged))
        XCTAssertTrue(FileManager.default.fileExists(atPath: staged.appendingPathComponent("Contents/MacOS").path))
    }

    /// The whole path against the live feed, short of quitting a real app:
    /// `SWEEP_UPDATE_FROM=2.3 swift test --filter testUpdatesFromTheLiveFeed`
    /// finds the newest release, downloads and verifies it, stages it over a
    /// stand-in bundle, swaps, and checks the bundle now holds that version.
    func testUpdatesFromTheLiveFeed() async throws {
        guard let from = ProcessInfo.processInfo.environment["SWEEP_UPDATE_FROM"] else {
            throw XCTSkip("set SWEEP_UPDATE_FROM to an older version")
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bundle = try fakeBundle(dir, "Sweep.app", marker: "old")
        let state = dir.appendingPathComponent("state")
        let checker = UpdateChecker(current: from, session: .shared, defaults: defaults())

        let found = try await checker.latest()
        let update = try XCTUnwrap(found, "the feed offers nothing newer than \(from)")
        XCTAssertTrue(update.asset.lastPathComponent.hasSuffix(".dmg"), "picked \(update.asset)")
        let dmg = try await checker.download(update)
        let staged = try XCTUnwrap(try checker.stage(dmg, replacing: bundle))
        let swap = try UpdateChecker.swapAfterExit(staged: staged, version: update.version, bundle: bundle,
                                                   pid: 0x7ffffff0, opener: "/usr/bin/true",
                                                   state: state, ticks: 100)
        let info = bundle.appendingPathComponent("Contents/Info.plist")
        while !FileManager.default.fileExists(atPath: info.path), swap.isRunning { usleep(50_000) }
        let plist = try XCTUnwrap(NSDictionary(contentsOf: info))
        XCTAssertEqual(plist["CFBundleShortVersionString"] as? String, update.version)
        XCTAssertTrue(UpdateChecker.signedByUs(bundle))
        // The new version's launch-time confirmation.
        XCTAssertEqual(UpdateChecker(current: update.version, session: .shared, defaults: defaults())
            .finishPendingUpdate(state: state), .updated(update.version))
        swap.waitUntilExit()
        XCTAssertEqual(swap.terminationStatus, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: bundle.path + ".old"))
        print("live update \(from) -> \(update.version) from \(update.asset.lastPathComponent)")
    }
}

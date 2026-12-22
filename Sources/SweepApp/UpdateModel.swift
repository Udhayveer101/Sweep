import AppKit
import Observation
import SweepCore
import SwiftUI

/// Finds, downloads and installs newer releases. Same design as Sweep VPN: a daily quiet check, a
/// reminder with "Update" and "Later", then the app replaces itself and reopens.
@MainActor
@Observable
final class UpdateModel {
    enum State: Equatable {
        case idle, checking, downloading, installing
        /// Downloaded and verified, waiting for a scan, cleanup or undo to be over.
        case waiting
        case failed(String)
    }

    private(set) var available: UpdateChecker.Update?
    private(set) var state: State = .idle
    /// What the last update or manual check found, shown until dismissed.
    var notice: String?

    private var timer: Timer?

    var isWorking: Bool { [.checking, .downloading, .installing, .waiting].contains(state) }

    /// Call once at launch: settles an update that was in flight, then checks daily for Macs that
    /// stay logged in for weeks.
    func start() {
        guard timer == nil else { return }
        switch UpdateChecker().finishPendingUpdate() {
        case .updated(let version)?: notice = "Updated to version \(version)."
        case .failed(let version, let reason)?: notice = "Version \(version) was not installed. \(reason)"
        case nil: break
        }
        UpdateChecker.discardStaged()
        timer = Timer.scheduledTimer(withTimeInterval: UpdateChecker.snoozeInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.checkQuietly() }
        }
        checkQuietly()
    }

    /// Being offline, up to date or snoozed all look the same: nothing appears.
    private func checkQuietly() {
        guard !isWorking else { return }
        state = .checking
        Task {
            available = await UpdateChecker().check()
            state = .idle
        }
    }

    /// The menu command. Ignores an outstanding "Later" and always answers.
    func checkNow() {
        guard !isWorking else { return }
        state = .checking
        notice = nil
        Task {
            do {
                available = try await UpdateChecker().latest()
                if available == nil { notice = "Sweep \(Bundle.main.shortVersion) is the latest version." }
            } catch {
                notice = "Sweep could not reach GitHub to check for updates."
            }
            state = .idle
        }
    }

    func later() {
        UpdateChecker().snooze()
        available = nil
        state = .idle
    }

    /// Downloads, verifies, then replaces this app and reopens it.
    ///
    /// `safeToQuit` is asked at the last moment rather than when the button is clicked: a scan or
    /// cleanup can start during the download, and quitting would cut it off or lose its undo.
    func install(safeToQuit: @escaping @MainActor () -> Bool) {
        guard let update = available, !isWorking else { return }
        state = .downloading
        let checker = UpdateChecker()
        Task {
            do {
                let dmg = try await checker.download(update)
                state = .installing
                // hdiutil and codesign take seconds; keep them off the main thread.
                let staged = try await Task.detached { () -> URL? in
                    if let staged = try checker.stage(dmg) { return staged }
                    try checker.reveal(dmg)
                    return nil
                }.value
                guard let staged else {
                    state = .failed("This copy of Sweep cannot replace itself here. The new version is open in Finder: drag it to Applications.")
                    return
                }
                while !safeToQuit() {
                    state = .waiting
                    try await Task.sleep(for: .seconds(1))
                }
                state = .installing
                try UpdateChecker.swapAfterExit(staged: staged, version: update.version)
                NSApp.terminate(nil)
            } catch UpdateChecker.UpdateError.digestMismatch {
                state = .failed("The download did not match its published checksum, so it was discarded.")
            } catch UpdateChecker.UpdateError.noSpace {
                state = .failed("There is not enough free disk space to install the update.")
            } catch UpdateChecker.UpdateError.untrustedSignature {
                state = .failed("The downloaded app is not signed by Sweep's developer, so it was not installed.")
            } catch {
                state = .failed("The update could not be downloaded. Check your connection and try again.")
            }
        }
    }
}

/// Sits above every screen, and only exists when there is something to say.
struct UpdateBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let updates = model.updates
        if let update = updates.available {
            row(symbol: "arrow.down.circle.fill", title: "Sweep \(update.version) is available", detail: detail) {
                Button("Later") { updates.later() }
                    .disabled(updates.isWorking)
                Button("Update") { updates.install { model.safeToQuit } }
                    .buttonStyle(.borderedProminent)
                    .disabled(updates.isWorking)
            }
        } else if let notice = updates.notice {
            row(symbol: "info.circle.fill", title: notice, detail: nil) {
                Button("OK") { updates.notice = nil }
            }
        }
    }

    private var detail: String {
        switch model.updates.state {
        case .idle, .checking: "Sweep downloads it, replaces itself and reopens."
        case .downloading: "Downloading and verifying…"
        case .installing: "Installing. Sweep will reopen…"
        case .waiting: "Ready. Sweep will restart once you finish here."
        case .failed(let why): why
        }
    }

    private func row(symbol: String, title: String, detail: String?,
                     @ViewBuilder actions: () -> some View) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: symbol).font(.title3).foregroundStyle(.tint).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body.weight(.medium))
                    if let detail { Text(detail).font(.callout).foregroundStyle(.secondary) }
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 12)
                actions()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 10)
            .background(.bar)
            Divider()
        }
    }
}

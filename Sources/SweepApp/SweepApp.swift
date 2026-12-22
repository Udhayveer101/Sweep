import SwiftUI
import SweepCore

@main
struct SweepApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        Window("Sweep", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 960, minHeight: 560)
                .task { await model.load() }
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { model.updates.checkNow() }
                    .disabled(model.updates.isWorking)
            }
            CommandGroup(after: .toolbar) {
                Button("Scan") { model.startScan() }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(model.isBusy)
                Button("Check for Malware") { model.protection.startScan() }
                    .disabled(model.isBusy || model.protection.isScanning)
                UninstallButton()
            }
        }

        Window("Uninstall an App", id: "uninstall") {
            UninstallView()
                .environment(model)
                .frame(minWidth: 560, minHeight: 440)
                .task { await model.load() }
        }

        Window("History", id: "history") {
            HistoryView()
                .environment(model)
                .frame(minWidth: 480, minHeight: 360)
                .task { await model.load() }
        }

        Settings {
            SettingsView().environment(model)
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 0) {
            UpdateBanner()
            SettingsReviewBanner()
            Group {
                switch model.phase {
                case .idle: HomeView()
                case .scanning: ScanningView()
                case .results: ResultsView()
                case .cleaning: CleaningView()
                case .done: DoneView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .animation(reduceMotion ? nil : .smooth(duration: 0.25), value: model.phase)
        .alert(model.problem?.title ?? "",
               isPresented: Binding(get: { model.problem != nil },
                                    set: { if !$0 { model.problem = nil } }),
               presenting: model.problem) { _ in
            Button("OK", role: .cancel) {}
        } message: { problem in
            Text(problem.message)
        }
    }
}

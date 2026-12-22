//
// BitchatApp.swift
// bitchat
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import SwiftUI
import UserNotifications
#if os(iOS)
import UniformTypeIdentifiers
#endif

@main
struct BitchatApp: App {
    nonisolated static let bundleID = Bundle.main.bundleIdentifier ?? "chat.b1tch4t"
    nonisolated static let groupID = resolvedGroupID(
        infoDictionary: Bundle.main.infoDictionary,
        bundleIdentifier: Bundle.main.bundleIdentifier
    )

    nonisolated static func resolvedGroupID(
        infoDictionary: [String: Any]?,
        bundleIdentifier: String?
    ) -> String {
        if let configured = (infoDictionary?["AppGroupID"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !configured.isEmpty,
           !configured.contains("$(") {
            return configured
        }
        let resolvedBundleID = bundleIdentifier ?? "chat.b1tch4t"
        return "group.\(resolvedBundleID)"
    }

    /// Returns shared `UserDefaults` for the configured App Group only when the
    /// running binary is entitled to that container. Calling
    /// `UserDefaults(suiteName:)` for an unprovisioned App Group detaches from
    /// `cfprefsd` and logs `Container: (null)` on every launch.
    nonisolated static func sharedUserDefaults(
        groupID: String = BitchatApp.groupID,
        containerURLProvider: (String) -> URL? = {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0)
        },
        defaultsProvider: (String) -> UserDefaults? = { UserDefaults(suiteName: $0) }
    ) -> UserDefaults? {
        guard containerURLProvider(groupID) != nil else { return nil }
        return defaultsProvider(groupID)
    }

    /// Nil only on iOS until a private mesh profile is available. Creating the
    /// runtime starts BLE, so nothing creates it before then.
    @State private var runtime: AppRuntime?
    @AppStorage(AppTheme.storageKey) private var appThemeRawValue = AppTheme.liquidGlass.rawValue
    #if os(iOS)
    @Environment(\.scenePhase) var scenePhase
    @UIApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    #elseif os(macOS)
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) var appDelegate
    #endif

    init() {
        // Must run before AppRuntime/KeychainManager/ChatViewModel write any
        // first-launch defaults or initialize networking, so 1.x upgrades keep
        // their existing Tor and RAM-only posture until the user chooses a mode.
        PrivacyModeSettings.migrateLegacyInstallIfNeeded()
        AppLanguageSettings.migrateLegacyOverrideIfNeeded()
        #if os(iOS)
        let initialRuntime = PrivateMeshConfig.isAvailable ? AppRuntime() : nil
        AppDelegate.registeredRuntime = initialRuntime
        #else
        let initialRuntime: AppRuntime? = AppRuntime()
        #endif
        _runtime = State(initialValue: initialRuntime)
        UNUserNotificationCenter.current().delegate = NotificationDelegate.shared
    }

    var body: some Scene {
        WindowGroup {
            if let runtime {
                rootView(runtime)
            } else {
                #if os(iOS)
                MeshProfileImportView(onProfileAvailable: startRuntimeIfProfileAvailable)
                #endif
            }
        }
        #if os(macOS)
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 960, height: 680)
        .windowResizability(.contentMinSize)
        .commands { RootTabCommands() }
        #endif
    }

    private func rootView(_ runtime: AppRuntime) -> some View {
        ContentView()
            .environment(\.appTheme, AppTheme(rawValue: appThemeRawValue) ?? .liquidGlass)
            .installAppEnvironment(runtime.environmentModels)
            .onAppear {
                appDelegate.runtime = runtime
                runtime.start()
            }
            .onOpenURL { url in
                runtime.handleOpenURL(url)
            }
            .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                if let url = activity.webpageURL {
                    runtime.handleOpenURL(url)
                }
            }
            #if os(iOS)
            .onChange(of: scenePhase) { _, newPhase in
                runtime.handleScenePhaseChange(newPhase)
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
                runtime.handleDidBecomeActiveNotification()
            }
            #elseif os(macOS)
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                runtime.handleMacDidBecomeActiveNotification()
            }
            #endif
    }

    #if os(iOS)
    private func startRuntimeIfProfileAvailable() {
        guard runtime == nil, PrivateMeshConfig.isAvailable else { return }
        let newRuntime = AppRuntime()
        AppDelegate.registeredRuntime = newRuntime
        runtime = newRuntime
    }
    #endif
}

#if os(iOS)
/// Shown instead of the app until a valid private mesh profile is imported.
private struct MeshProfileImportView: View {
    let onProfileAvailable: @MainActor () -> Void

    @State private var isImporting = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(spacing: 16) {
            Text(verbatim: "Private mesh profile required")
                .font(.headline)
            Text(verbatim: "Import your PrivateMesh.json once. It stays on this device and is kept across app updates.")
                .multilineTextAlignment(.center)
            Button {
                errorMessage = nil
                isImporting = true
            } label: {
                Text(verbatim: "Import Profile")
            }
            .buttonStyle(.borderedProminent)
            if let errorMessage {
                Text(verbatim: errorMessage)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
            }
        }
        .padding()
        .fileImporter(isPresented: $isImporting, allowedContentTypes: [.json]) { result in
            importProfile(result)
        }
        // A stored profile is unreadable until the first unlock after a reboot.
        .onAppear { onProfileAvailable() }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            onProfileAvailable()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataDidBecomeAvailableNotification)) { _ in
            onProfileAvailable()
        }
    }

    private func importProfile(_ result: Result<URL, Error>) {
        let data: Data
        do {
            data = try Self.read(result.get())
        } catch {
            errorMessage = "The file could not be read."
            return
        }
        guard PrivateMeshConfig.parse(data) != nil else {
            errorMessage = "Not a valid profile. It must contain only service_uuid, characteristic_uuid and mesh_id, as three different, non-stock UUIDv4 values."
            return
        }
        do {
            try PrivateMeshConfig.importProfile(data)
        } catch {
            errorMessage = "The profile could not be saved on this device."
            return
        }
        onProfileAvailable()
    }

    /// Bounded, coordinated read so a not-yet-downloaded cloud file works.
    private static func read(_ url: URL) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var result: Result<Data, Error> = .failure(CocoaError(.fileReadUnknown))
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { readURL in
            result = Result {
                let handle = try FileHandle(forReadingFrom: readURL)
                defer { try? handle.close() }
                // One byte past the limit is enough for `parse` to reject it.
                return try handle.read(upToCount: PrivateMeshConfig.maxProfileBytes + 1) ?? Data()
            }
        }
        if let coordinationError { throw coordinationError }
        return try result.get()
    }
}
#endif

#if os(macOS)
private struct RootTabSelectionKey: FocusedValueKey {
    typealias Value = @MainActor (AppRootTab) -> Void
}

extension FocusedValues {
    var selectBitchatTab: (@MainActor (AppRootTab) -> Void)? {
        get { self[RootTabSelectionKey.self] }
        set { self[RootTabSelectionKey.self] = newValue }
    }
}

/// Each window publishes its own handler, including when a text field has focus.
private struct RootTabCommands: Commands {
    @FocusedValue(\.selectBitchatTab) private var selectTab

    var body: some Commands {
        CommandGroup(replacing: .appSettings) {
            Button(String(localized: "chats.accessibility.settings", defaultValue: "Settings…", comment: "macOS Settings menu command")) {
                selectTab?(.settings)
            }
            .keyboardShortcut(",", modifiers: .command)
            .disabled(selectTab == nil)
        }
        CommandMenu(String(localized: "commands.menu.navigate", defaultValue: "Navigate", comment: "macOS Navigate menu title")) {
            Button(String(localized: "tabs.chats", defaultValue: "Chats", comment: "macOS Navigate menu item for Chats tab")) {
                selectTab?(.chats)
            }
            .keyboardShortcut("1", modifiers: .command)
            .disabled(selectTab == nil)

            Button(String(localized: "tabs.nearby", defaultValue: "Nearby", comment: "macOS Navigate menu item for Nearby tab")) {
                selectTab?(.nearby)
            }
            .keyboardShortcut("2", modifiers: .command)
            .disabled(selectTab == nil)

            Button(String(localized: "tabs.places", defaultValue: "Places", comment: "macOS Navigate menu item for Places tab")) {
                selectTab?(.places)
            }
            .keyboardShortcut("3", modifiers: .command)
            .disabled(selectTab == nil)

            Button(String(localized: "chats.accessibility.settings", defaultValue: "Settings", comment: "macOS Navigate menu item for Settings tab")) {
                selectTab?(.settings)
            }
            .keyboardShortcut("4", modifiers: .command)
            .disabled(selectTab == nil)
        }
    }
}
#endif

#if os(iOS)
import BackgroundTasks
import UIKit

final class AppDelegate: NSObject, UIApplicationDelegate {
    /// Fallback reference populated in `BitchatApp.init()` so cold background
    /// launches (`BGAppRefreshTask`, silent push) reach `AppRuntime` even before
    /// SwiftUI fires `ContentView.onAppear`.
    @MainActor static weak var registeredRuntime: AppRuntime?
    weak var runtime: AppRuntime?

    @MainActor
    private var resolvedRuntime: AppRuntime? {
        runtime ?? Self.registeredRuntime
    }

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        // Clear any unencrypted snapshots cached under builds where Everyday
        // Mode defaulted the cover off, wire up per-conversation RAM-only
        // detection, and install before the first background transition.
        if !TestEnvironment.isRunningTests {
            PrivacyScreen.shared.clearPreMigrationSnapshotsIfNeeded()
        }
        PrivacyScreen.shared.setSensitiveSurfaceProvider { [weak self] in
            guard let runtime = self?.resolvedRuntime else { return false }
            return runtime.chatViewModel.encryptedHistoryStore.hasActiveEphemeralChat(in: runtime.conversations)
        }
        PrivacyScreen.shared.install()
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: PushWakeupSettings.bgRefreshTaskIdentifier,
            using: nil
        ) { [weak self] task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { @MainActor [weak self] in
                guard let runtime = self?.resolvedRuntime else {
                    refreshTask.setTaskCompleted(success: false)
                    return
                }
                await runtime.handleBackgroundRefreshTask(refreshTask)
            }
        }
        Task { @MainActor in
            PushWakeupService.shared.syncExtensionBridgeIfAvailable()
        }
        let restoredCentrals = (launchOptions?[.bluetoothCentrals] as? [String]) ?? []
        let restoredPeripherals = (launchOptions?[.bluetoothPeripherals] as? [String]) ?? []
        if !restoredCentrals.isEmpty || !restoredPeripherals.isEmpty {
            resolvedRuntime?.handleBluetoothBackgroundRestorationLaunch(
                centralIdentifiers: restoredCentrals,
                peripheralIdentifiers: restoredPeripherals
            )
        }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in
            PushWakeupService.shared.updateDeviceToken(deviceToken)
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Task { @MainActor in
            PushWakeupService.shared.handleRegistrationFailure(error)
        }
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        Task { @MainActor [weak self] in
            guard let runtime = self?.resolvedRuntime else {
                completionHandler(.noData)
                return
            }
            let outcome = await runtime.handleSilentPushWakeup(userInfo: userInfo)
            switch outcome {
            case .newData: completionHandler(.newData)
            case .noData: completionHandler(.noData)
            case .failed: completionHandler(.failed)
            }
        }
    }

    func applicationWillTerminate(_ application: UIApplication) {
        resolvedRuntime?.applicationWillTerminate()
    }
}
#endif

#if os(macOS)
import AppKit

final class MacAppDelegate: NSObject, NSApplicationDelegate {
    weak var runtime: AppRuntime?

    func applicationWillTerminate(_ notification: Notification) {
        runtime?.applicationWillTerminate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}
#endif

final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = NotificationDelegate()
    @MainActor weak var runtime: AppRuntime?

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        handleReceivedNotification(
            identifier: response.notification.request.identifier,
            actionIdentifier: response.actionIdentifier,
            userInfo: response.notification.request.content.userInfo,
            isRemote: response.notification.request.trigger is UNPushNotificationTrigger,
            completionHandler: completionHandler
        )
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        handleWillPresentNotification(
            identifier: notification.request.identifier,
            userInfo: notification.request.content.userInfo,
            completionHandler: completionHandler
        )
    }

    func handleReceivedNotification(
        identifier: String,
        actionIdentifier: String,
        userInfo: [AnyHashable: Any],
        isRemote: Bool = false,
        completionHandler: @escaping () -> Void
    ) {
        nonisolated(unsafe) let userInfo = userInfo
        nonisolated(unsafe) let finish = completionHandler

        // Complete on the main actor after the response is handled: UIKit's
        // completion handler asserts main-thread execution (the nonisolated
        // Swift `async` delegate bridge invokes it on the cooperative pool and
        // aborts), and for a background wave action the system may suspend the
        // app as soon as the handler runs, which would drop the queued BLE send.
        Task { @MainActor in
            self.runtime?.handleNotificationResponse(
                identifier: identifier,
                actionIdentifier: actionIdentifier,
                userInfo: userInfo,
                isRemote: isRemote
            )
            if actionIdentifier == NotificationService.waveActionID {
                // Give CoreBluetooth a brief window to flush the queued GATT
                // write before returning control to the system.
                try? await Task.sleep(for: .milliseconds(350))
            }
            finish()
        }
    }

    func handleWillPresentNotification(
        identifier: String,
        userInfo: [AnyHashable: Any],
        completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        nonisolated(unsafe) let userInfo = userInfo
        nonisolated(unsafe) let finish = completionHandler

        Task { @MainActor in
            let options = await self.runtime?.presentationOptions(
                forNotificationIdentifier: identifier,
                userInfo: userInfo
            ) ?? [.banner, .sound]
            finish(options)
        }
    }
}

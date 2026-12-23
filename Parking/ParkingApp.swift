import AppIntents
import BackgroundTasks
import SwiftUI

enum CubeSmartBackgroundRefresh {
    static let taskIdentifier = Bundle.main.bundleIdentifier! + ".session-refresh"
    private(set) static var lastScheduleStatus = "Not requested."

    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: taskIdentifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            handle(refreshTask)
        }
    }

    static func scheduleIfNeeded() {
        cancel()
        guard let session = KeychainStore.loadSession(),
              session.refreshToken != nil else {
            lastScheduleStatus = "Not scheduled; no refresh token is stored."
            return
        }

        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        if let expiresAt = session.expiresAt {
            // Ask iOS to consider the refresh during the final 30 minutes.
            // The system may defer this; foreground activation remains the
            // authoritative safety net.
            request.earliestBeginDate = max(
                Date().addingTimeInterval(60),
                expiresAt.addingTimeInterval(-30 * 60)
            )
        } else {
            // If the provider omits expiry metadata, refresh conservatively.
            request.earliestBeginDate = Date().addingTimeInterval(4 * 60 * 60)
        }

        do {
            try BGTaskScheduler.shared.submit(request)
            lastScheduleStatus = "Scheduled as a best-effort background refresh."
        } catch {
            lastScheduleStatus = "Unavailable: \(error.localizedDescription)"
        }
    }

    static func cancel() {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: taskIdentifier)
    }

    private static func handle(_ task: BGAppRefreshTask) {
        scheduleIfNeeded()
        task.expirationHandler = {}

        Task {
            guard let session = KeychainStore.loadSession(),
                  session.refreshToken != nil else {
                task.setTaskCompleted(success: true)
                return
            }

            let refreshDue: Bool
            if let expiresAt = session.expiresAt {
                refreshDue = Date().addingTimeInterval(30 * 60) >= expiresAt
            } else {
                refreshDue = true
            }

            guard refreshDue else {
                task.setTaskCompleted(success: true)
                return
            }

            do {
                let refreshed = try await CubeSmartClient().refresh(session)
                try KeychainStore.saveSession(refreshed)
                task.setTaskCompleted(success: true)
            } catch {
                // Keep the existing record. The next foreground activation
                // will retry once, then use silent/visible sign-in fallback.
                task.setTaskCompleted(success: false)
            }
        }
    }
}

@main
struct ParkingApp: App {
    init() {
        CubeSmartBackgroundRefresh.register()
        CubeSmartBackgroundRefresh.scheduleIfNeeded()
        CubeSmartGateShortcuts.updateAppShortcutParameters()
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

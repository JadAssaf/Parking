import AppIntents
import CoreLocation

struct OpenCubeSmartGateIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Parking Gate"
    static let description = IntentDescription("Open the preferred gate with Parking.")
    // The command is safe to run from the lock screen: the selected gate
    // context is device-only, the current phone location is checked
    // immediately before the request, and the gateway still enforces the
    // authenticated CubeSmart session.
    static let authenticationPolicy: IntentAuthenticationPolicy = .alwaysAllowed
    static let openAppWhenRun = false

    // A foreground-immediate intent asks iOS to bring the app forward, which
    // can force an unlock. Run the gate action in the background instead.
    // Background location remains mandatory so the safety geofence is still
    // evaluated immediately before the gateway request.
    @available(iOS 26.0, *)
    static let supportedModes: IntentModes = [.background]

    static var parameterSummary: some ParameterSummary {
        Summary("Open parking gate")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard let context = KeychainStore.loadGateContext() else {
            return .result(dialog: "Open Parking once so it can finish signing in and selecting the gate.")
        }
        guard let savedSession = KeychainStore.loadSession(),
              !savedSession.gatewayToken.isEmpty else {
            return .result(dialog: "Parking needs a visible sign-in. Open the app and sign in again.")
        }

        let client = CubeSmartClient()
        let activeSession: OAuthSession
        do {
            activeSession = try await activate(savedSession, client: client)
        } catch let error as CubeSmartError where error.isRefreshRejected {
            KeychainStore.clearSession()
            return .result(dialog: "CubeSmart rejected the saved session. Open the app and sign in again.")
        } catch {
            return .result(dialog: "The saved CubeSmart session could not be refreshed right now. Try again when the phone is online.")
        }

        let location: CLLocation
        do {
            location = try await CurrentLocationProvider().requestLocation()
        } catch let error as CurrentLocationError {
            if case .backgroundAuthorizationRequired = error {
                return .result(dialog: "Locked-phone gate commands need Parking to have Always location access. Open Parking once and allow Always location in Settings.")
            }
            return .result(dialog: IntentDialog(stringLiteral: error.localizedDescription))
        } catch {
            return .result(dialog: "A current location was not available, so the gate was not opened.")
        }

        let facility = CLLocation(
            latitude: context.facilityLatitude,
            longitude: context.facilityLongitude
        )
        guard location.distance(from: facility) <= 10 * 1_609.344 else {
            return .result(dialog: "You are outside the 10-mile access radius.")
        }

        do {
            try await sendOpen(context: context, token: activeSession.gatewayToken, client: client)
        } catch let error as CubeSmartError where error.isAuthorizationFailure {
            // Exactly one refresh and retry is allowed for the Siri path.
            guard activeSession.refreshToken != nil else {
                KeychainStore.clearSession()
                return .result(dialog: "CubeSmart rejected the saved session. Open the app and sign in again.")
            }

            let refreshedSession: OAuthSession
            do {
                refreshedSession = try await client.refresh(activeSession)
                try KeychainStore.saveSession(refreshedSession)
            } catch let refreshError as CubeSmartError where refreshError.isRefreshRejected {
                KeychainStore.clearSession()
                return .result(dialog: "CubeSmart rejected the saved session. Open the app and sign in again.")
            } catch {
                return .result(dialog: "CubeSmart could not refresh the saved session right now. Try again when the phone is online.")
            }

            do {
                try await sendOpen(context: context, token: refreshedSession.gatewayToken, client: client)
            } catch let retryError as CubeSmartError where retryError.isAuthorizationFailure {
                KeychainStore.clearSession()
                return .result(dialog: "CubeSmart rejected the refreshed session. Open the app and sign in again.")
            } catch {
                return .result(dialog: "The CubeSmart gate request failed after the session refresh.")
            }
        } catch {
            return .result(dialog: "The CubeSmart gate request failed.")
        }

        return .result(dialog: "Gate open command sent.")
    }

    private func activate(_ session: OAuthSession, client: CubeSmartClient) async throws -> OAuthSession {
        guard !session.isExpired else {
            guard session.refreshToken != nil else {
                throw CubeSmartError.sessionUnavailable
            }
            let refreshed = try await client.refresh(session)
            try KeychainStore.saveSession(refreshed)
            return refreshed
        }

        // Persist a legacy implicit-flow token in the structured session form
        // as soon as Siri successfully activates it.
        try KeychainStore.saveSession(session)
        return session
    }

    private func sendOpen(
        context: GateContext,
        token: String,
        client: CubeSmartClient
    ) async throws {
        _ = try await client.postJSON(
            path: "GateAccess/open",
            body: [
                "deviceID": context.deviceID,
                "facilityId": context.facilityID,
                "cardNumber": context.gateCode
            ],
            token: token
        )
    }
}

struct CubeSmartGateShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: OpenCubeSmartGateIntent(),
            phrases: [
                "Open the \(.applicationName) gate",
                "Open the gate with \(.applicationName)",
                "Open my gate using \(.applicationName)",
                "Tell \(.applicationName) to open the gate"
            ],
            shortTitle: "Open gate",
            systemImageName: "lock.open"
        )
    }
}

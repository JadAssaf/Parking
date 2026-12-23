import CoreLocation
import SwiftUI
import UIKit

@MainActor
final class GateStore: ObservableObject {
    @Published var signedIn: Bool
    @Published var status = "Not signed in."
    @Published var isBusy = false
    @Published var showingAuth = false
    @Published var authorizeURL: URL?
    @Published private(set) var sessionRefreshable = false
    @Published private(set) var sessionDiagnostics = "No active OAuth session."
    @Published private(set) var lastAuthenticationDiagnostic: String?
    @Published private(set) var isSilentLogin = false
    @Published private(set) var facilityID = ""
    @Published private(set) var gateCode = ""
    @Published private(set) var canSetFacilityLocation = false
    @Published private(set) var facilityLatitude: Double?
    @Published private(set) var facilityLongitude: Double?
    @Published private(set) var locationAuthorizationStatus: CLAuthorizationStatus = .notDetermined
    @Published var devices: [AccessDevice] = []
    @Published var pendingDevice: AccessDevice?
    @Published private(set) var preferredDeviceID: String?

    let locationGate = LocationGate()
    private let client = CubeSmartClient()
    private var session: OAuthSession?
    private var oauthState: String?
    private var oauthCodeVerifier: String?
    private var oauthRedirectURI = CubeSmartConfig.redirectURI
    private var oauthLoginMode: OAuthLoginMode = .authorizationCode
    private var didRestore = false
    private var pendingLocationAction: PendingLocationAction?
    private var silentLoginFallbackTask: Task<Void, Never>?
    private var browserLoginActive = false

    private enum OAuthLoginMode {
        case authorizationCode
        case legacyImplicit
        case silentImplicit
    }

    private enum PendingLocationAction {
        case discover
        case open(AccessDevice)
    }

    var accountAccessLoaded: Bool {
        !facilityID.isEmpty && !gateCode.isEmpty
    }

    var facilityLocationLoaded: Bool {
        facilityLatitude != nil && facilityLongitude != nil
    }

    var handsFreeLocationReady: Bool {
        locationAuthorizationStatus == .authorizedAlways
    }

    var handsFreeLocationSummary: String {
        switch locationAuthorizationStatus {
        case .authorizedAlways:
            return "Hands-free location is enabled."
        case .authorizedWhenInUse:
            return "Locked-phone Siri needs Always location access."
        case .notDetermined:
            return "Enable Always location for locked-phone Siri."
        case .denied, .restricted:
            return "Location access is off. Enable Always in Settings."
        @unknown default:
            return "Location authorization is unavailable."
        }
    }

    var preferredDevice: AccessDevice? {
        guard let preferredDeviceID else { return nil }
        return devices.first { $0.id == preferredDeviceID }
    }

    init() {
        let savedSession = KeychainStore.loadSession()
        session = savedSession
        signedIn = savedSession != nil
        sessionRefreshable = savedSession?.refreshToken != nil
        sessionDiagnostics = savedSession.map {
            "\($0.diagnosticSummary); background: \(CubeSmartBackgroundRefresh.lastScheduleStatus)"
        } ?? "No active OAuth session."
        preferredDeviceID = KeychainStore.loadGateContext()?.deviceID
        locationAuthorizationStatus = locationGate.authorizationStatus

        locationGate.onLocationUpdate = { [weak self] in
            Task { @MainActor [weak self] in
                self?.resumePendingLocationAction()
            }
        }
        locationGate.onAuthorizationChange = { [weak self] authorizationStatus in
            Task { @MainActor [weak self] in
                self?.locationAuthorizationDidChange(authorizationStatus)
            }
        }
        locationGate.onLocationFailure = { [weak self] error in
            Task { @MainActor [weak self] in
                self?.locationRequestFailed(error)
            }
        }

        if savedSession != nil, locationAuthorizationStatus == .authorizedAlways {
            locationGate.startBackgroundLocationMonitoring()
        }

        if savedSession != nil {
            restoreSavedGateContext()
            if preferredDevice != nil {
                status = "Saved gate restored. Verifying access…"
            }
        }
    }

    func restoreSession() async {
        guard !didRestore else { return }
        didRestore = true

        guard let savedSession = session ?? KeychainStore.loadSession(),
              !savedSession.gatewayToken.isEmpty else {
            beginLogin(automatic: true)
            return
        }

        guard await activateSession(savedSession) != nil else { return }
        await bootstrapAccount()
    }

    /// Rehydrates the last selected access point immediately, then refreshes
    /// the account profile when the app becomes active again. This avoids a
    /// blank gate screen when a foreground handoff arrives while a prior
    /// network request was interrupted or deferred.
    func refreshForActivation() async {
        guard !showingAuth else { return }

        let savedSession = session ?? KeychainStore.loadSession()
        guard let savedSession, !savedSession.gatewayToken.isEmpty else { return }

        session = savedSession
        signedIn = true
        sessionRefreshable = savedSession.refreshToken != nil
        restoreSavedGateContext()
        guard !isBusy else { return }
        didRestore = true
        await bootstrapAccount()
    }

    func refreshAccount() {
        Task { @MainActor [weak self] in
            await self?.refreshForActivation()
        }
    }

    func requestHandsFreeLocationAccess() {
        guard locationAuthorizationStatus != .authorizedAlways else {
            status = "Hands-free location is already enabled."
            return
        }
        guard locationAuthorizationStatus != .denied,
              locationAuthorizationStatus != .restricted else {
            status = "Location access is off. Enable Always location for CubeSmarter in Settings."
            return
        }
        status = "Requesting Always location access for locked-phone Siri…"
        locationGate.requestHandsFreeAuthorization()
    }

    func beginLogin(automatic: Bool = false) {
        guard !showingAuth else { return }
        startLogin(
            mode: .authorizationCode,
            statusMessage: automatic
                ? "CubeSmart session needs a visible sign-in."
                : "CubeSmart sign-in opened inside the app."
        )
    }

    func beginBrowserLogin() {
        guard !showingAuth else { return }
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil

        let state = UUID().uuidString
        let nonce = UUID().uuidString
        let pkce = PKCEPair.make()
        oauthLoginMode = .authorizationCode
        oauthState = state
        oauthCodeVerifier = pkce.verifier
        oauthRedirectURI = CubeSmartConfig.customRedirectURI
        isSilentLogin = false
        isBusy = true
        browserLoginActive = true
        status = "Opening CubeSmart sign-in in the secure iOS browser…"

        let url = client.authorizationURL(
            state: state,
            nonce: nonce,
            codeChallenge: pkce.challenge,
            redirectURI: oauthRedirectURI
        )
        CubeSmartSystemAuthSession.shared.start(
            url: url,
            callbackURLScheme: CubeSmartConfig.customRedirectURI.scheme ?? "cubesmartmobile"
        ) { [weak self] result in
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.browserLoginActive else { return }
                self.browserLoginActive = false
                self.isBusy = false
                switch result {
                case let .success(callbackURL):
                    self.handleAuthCallback(callbackURL)
                case let .failure(error):
                    self.lastAuthenticationDiagnostic = "Secure browser sign-in failed: \(sanitizedOAuthText(error.localizedDescription) ?? "unknown browser error")"
                    self.oauthState = nil
                    self.oauthCodeVerifier = nil
                    self.oauthRedirectURI = CubeSmartConfig.redirectURI
                    self.startLogin(
                        mode: .authorizationCode,
                        statusMessage: "Secure browser sign-in was unavailable. Continuing with the visible in-app sign-in page…"
                    )
                }
            }
        }

        // If the provider rejects the custom callback before redirecting, an
        // ASWebAuthenticationSession can otherwise remain on an error page.
        // Give normal login/MFA time to finish, then offer the visible flow.
        silentLoginFallbackTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 90_000_000_000)
            guard !Task.isCancelled,
                  let self,
                  self.browserLoginActive,
                  self.oauthState != nil else { return }
            self.browserLoginActive = false
            CubeSmartSystemAuthSession.shared.cancel()
            self.oauthState = nil
            self.oauthCodeVerifier = nil
            self.oauthRedirectURI = CubeSmartConfig.redirectURI
            self.startLogin(
                mode: .authorizationCode,
                statusMessage: "Secure browser sign-in did not return. Continuing with the visible in-app sign-in page…"
            )
        }
    }

    func handleAuthCallback(_ url: URL) {
        guard isAuthCallback(url) else { return }

        let values = parseCallbackValues(url)
        guard let expectedState = oauthState,
              values["state"] == expectedState else {
            status = "OAuth state validation failed."
            return
        }

        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil

        if let callbackError = values["error"] {
            let detail = [callbackError, values["error_description"]]
                .compactMap { sanitizedOAuthText($0) }
                .joined(separator: ": ")
            lastAuthenticationDiagnostic = "OAuth callback returned \(detail.isEmpty ? "an error" : detail)."
            if oauthLoginMode == .authorizationCode || oauthLoginMode == .silentImplicit {
                startLogin(
                    mode: .legacyImplicit,
                    statusMessage: oauthLoginMode == .silentImplicit
                        ? "CubeSmart requires a visible sign-in. Continuing with MFA/login…"
                        : "CubeSmart did not accept authorization-code sign-in. Continuing with the visible legacy sign-in…"
                )
            } else {
                isSilentLogin = false
                showingAuth = false
                status = "CubeSmart sign-in returned an error."
            }
            return
        }

        switch oauthLoginMode {
        case .authorizationCode:
            if let code = values["code"],
               !code.isEmpty,
               let verifier = oauthCodeVerifier,
               !verifier.isEmpty {
                let redirectURI = oauthRedirectURI
                oauthState = nil
                oauthCodeVerifier = nil
                isBusy = true
                status = "Finishing CubeSmart sign-in securely…"

                Task { @MainActor [weak self] in
                    guard let self else { return }
                    do {
                        let newSession = try await self.client.exchangeCode(
                            code,
                            codeVerifier: verifier,
                            redirectURI: redirectURI
                        )
                        self.acceptSession(newSession)
                    } catch {
                        let detail = sanitizedOAuthText(error.localizedDescription) ?? "unknown exchange error"
                        self.lastAuthenticationDiagnostic = "Authorization-code exchange failed: \(detail)"
                        self.session = nil
                        self.signedIn = false
                        self.isBusy = false
                        KeychainStore.clearSession()
                        self.startLogin(
                            mode: .legacyImplicit,
                            statusMessage: "Authorization-code sign-in was rejected (\(detail)). Continuing with visible compatibility sign-in…"
                        )
                    }
                }
                return
            }

            // A provider may still return the legacy token shape while the
            // code flow is being rolled out. Accept it only after state
            // validation, then retain it as a non-refreshable session.
            if let legacyToken = values["id_token"] ?? values["access_token"],
               !legacyToken.isEmpty {
                finishLegacyLogin(with: legacyToken)
            } else {
                lastAuthenticationDiagnostic = "CubeSmart did not return an authorization code."
                startLogin(
                    mode: .legacyImplicit,
                    statusMessage: "CubeSmart did not return an authorization code. Continuing with the visible legacy sign-in…"
                )
            }

        case .legacyImplicit, .silentImplicit:
            guard let legacyToken = values["id_token"] ?? values["access_token"],
                  !legacyToken.isEmpty else {
                if oauthLoginMode == .silentImplicit {
                    startLogin(
                        mode: .legacyImplicit,
                        statusMessage: "CubeSmart did not allow silent sign-in. Continuing with visible MFA/login…"
                    )
                } else {
                    lastAuthenticationDiagnostic = "CubeSmart returned no usable token in the authorization callback."
                    showingAuth = false
                    status = "CubeSmart sign-in completed without a usable mobile token."
                }
                return
            }
            finishLegacyLogin(with: legacyToken)
        }
    }

    func signOut() {
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil
        CubeSmartSystemAuthSession.shared.cancel()
        locationGate.stopBackgroundLocationMonitoring()
        browserLoginActive = false
        KeychainStore.clear()
        session = nil
        oauthState = nil
        oauthCodeVerifier = nil
        oauthRedirectURI = CubeSmartConfig.redirectURI
        signedIn = false
        sessionRefreshable = false
        sessionDiagnostics = "No active OAuth session."
        lastAuthenticationDiagnostic = nil
        isSilentLogin = false
        devices = []
        pendingDevice = nil
        preferredDeviceID = nil
        pendingLocationAction = nil
        canSetFacilityLocation = false
        facilityID = ""
        gateCode = ""
        facilityLatitude = nil
        facilityLongitude = nil
        status = "Signed out on this device."
    }

    func discoverDevices() {
        Task { @MainActor [weak self] in
            await self?.discoverDevicesAsync()
        }
    }

    func open(_ device: AccessDevice) {
        Task { @MainActor [weak self] in
            await self?.openAsync(device)
        }
    }

    func useForSiri(_ device: AccessDevice) {
        guard saveAsSiriTarget(device) else { return }
        status = "Ready. Say “Hey Siri, open the parking gate.”"
    }

#if DEBUG
    func testSavedSessionRenewal() {
        guard let candidate = session ?? KeychainStore.loadSession(),
              let refreshToken = candidate.refreshToken,
              !refreshToken.isEmpty else {
            status = "Development check unavailable: this session has no refresh token."
            return
        }

        let forcedExpiry = OAuthSession(
            gatewayToken: candidate.gatewayToken,
            refreshToken: refreshToken,
            expiresAt: Date(timeIntervalSince1970: 0),
            flow: candidate.flow ?? .authorizationCode
        )
        session = forcedExpiry
        sessionRefreshable = true
        isBusy = true
        status = "Development check: forcing expiry and redeeming the saved refresh token…"

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isBusy = false }
            guard let refreshed = await self.activateSession(forcedExpiry) else { return }
            self.status = "Development check passed: refresh succeeded without a visible login."
            self.sessionDiagnostics = "\(refreshed.diagnosticSummary); forced-expiry refresh passed; Keychain save succeeded."
        }
    }
#endif

    func cancelLogin() {
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil
        CubeSmartSystemAuthSession.shared.cancel()
        browserLoginActive = false
        oauthState = nil
        oauthCodeVerifier = nil
        oauthRedirectURI = CubeSmartConfig.redirectURI
        isSilentLogin = false
        showingAuth = false
        if !signedIn {
            status = "Sign-in canceled."
        }
    }

    var sessionRetentionDescription: String {
        if sessionRefreshable {
            return "Refresh token present. The app and Siri renew this session before expiry; iOS background refresh is best-effort."
        }
        return "No refresh token is present. This session may expire and require CubeSmart sign-in again."
    }

    private func startLogin(mode: OAuthLoginMode, statusMessage: String) {
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil
        let state = UUID().uuidString
        let nonce = UUID().uuidString
        oauthLoginMode = mode
        oauthState = state
        isSilentLogin = mode == .silentImplicit
        oauthRedirectURI = CubeSmartConfig.redirectURI

        switch mode {
        case .authorizationCode:
            let pkce = PKCEPair.make()
            oauthCodeVerifier = pkce.verifier
            authorizeURL = client.authorizationURL(
                state: state,
                nonce: nonce,
                codeChallenge: pkce.challenge
            )
        case .legacyImplicit:
            oauthCodeVerifier = nil
            authorizeURL = client.legacyImplicitAuthorizationURL(state: state, nonce: nonce)
        case .silentImplicit:
            oauthCodeVerifier = nil
            authorizeURL = client.silentImplicitAuthorizationURL(state: state, nonce: nonce)
        }

        showingAuth = true
        status = statusMessage

        if mode == .silentImplicit {
            silentLoginFallbackTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 15_000_000_000)
                guard !Task.isCancelled,
                      let self,
                      self.showingAuth,
                      self.oauthLoginMode == .silentImplicit else { return }
                self.startLogin(
                    mode: .legacyImplicit,
                    statusMessage: "CubeSmart silent sign-in timed out. Continuing with visible MFA/login…"
                )
            }
        }
    }

    private func finishLegacyLogin(with token: String) {
        oauthState = nil
        oauthCodeVerifier = nil
        oauthRedirectURI = CubeSmartConfig.redirectURI
        let legacySession = OAuthSession(
            gatewayToken: token,
            refreshToken: nil,
            expiresAt: TokenInspector.expirationDate(of: token),
            flow: .legacyImplicit
        )
        acceptSession(legacySession)
    }

    private func acceptSession(_ newSession: OAuthSession) {
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil
        do {
            try KeychainStore.saveSession(newSession)
        } catch {
            session = nil
            signedIn = false
            sessionRefreshable = false
            sessionDiagnostics = "OAuth session received, but device-only Keychain save failed: \(error.localizedDescription)"
            isSilentLogin = false
            showingAuth = false
            isBusy = false
            status = "Sign-in completed, but this device could not securely retain the session."
            return
        }
        session = newSession
        signedIn = true
        sessionRefreshable = newSession.refreshToken != nil
        sessionDiagnostics = "\(newSession.diagnosticSummary); Keychain save succeeded; background: \(CubeSmartBackgroundRefresh.lastScheduleStatus)"
        if newSession.flow == .authorizationCode, newSession.refreshToken != nil {
            lastAuthenticationDiagnostic = nil
        } else if newSession.refreshToken == nil {
            let providerNote = newSession.flow == .legacyImplicit
                ? "Compatibility legacy sign-in is active."
                : "CubeSmart returned no refresh token."
            lastAuthenticationDiagnostic = providerNote
        }
        isSilentLogin = false
        showingAuth = false
        isBusy = true
        status = newSession.refreshToken == nil
            ? "Signed in. CubeSmart did not grant offline refresh; saved sign-in will be tried silently when this session expires."
            : "Signed in. Loading the account access profile…"

        Task { @MainActor [weak self] in
            await self?.bootstrapAccount()
        }
    }

    private func discoverDevicesAsync() async {
        guard !isBusy else { return }
        guard await activateCurrentSession() != nil else { return }
        guard !facilityID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !gateCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            status = "CubeSmart has not returned gate access for this account."
            return
        }
        guard let latitude = facilityLatitude, let longitude = facilityLongitude else {
            status = "CubeSmart did not return a usable facility location, so proximity cannot be verified."
            return
        }
        guard requireNearbyLocation(latitude: latitude, longitude: longitude, for: .discover) else { return }

        let requestFacilityID = facilityID.trimmingCharacters(in: .whitespacesAndNewlines)
        let requestGateCode = gateCode.trimmingCharacters(in: .whitespacesAndNewlines)
        isBusy = true
        status = "Loading access points…"
        defer { isBusy = false }

        do {
            let raw = try await requestWithSessionRetry { [client] token in
                try await client.postJSON(
                    path: "GateAccess/getdevices",
                    body: ["facilityId": requestFacilityID, "cardCode": requestGateCode],
                    token: token
                )
            }
            let loadedDevices = CubeSmartJSON.devices(from: raw)
            if loadedDevices.isEmpty {
                if devices.isEmpty {
                    status = "No access points were returned for this facility."
                } else {
                    status = "CubeSmart returned no access points. Keeping the last saved access point while the connection is retried."
                }
            } else {
                devices = loadedDevices
                configureSiriTarget(from: loadedDevices)
                if let preferredDevice {
                    status = preferredDeviceStatus(for: preferredDevice)
                } else {
                    status = "Choose which access point Siri should open."
                }
            }
        } catch {
            present(error: error, fallback: "Could not load access points: \(error.localizedDescription)")
        }
    }

    private func openAsync(_ device: AccessDevice) async {
        guard await activateCurrentSession() != nil else { return }
        let requestFacilityID = facilityID.trimmingCharacters(in: .whitespacesAndNewlines)
        let requestGateCode = gateCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !requestFacilityID.isEmpty, !requestGateCode.isEmpty else {
            status = "CubeSmart has not returned gate access for this account."
            return
        }
        guard let latitude = facilityLatitude, let longitude = facilityLongitude else {
            status = "CubeSmart did not return a usable facility location, so proximity cannot be verified."
            return
        }
        guard requireNearbyLocation(latitude: latitude, longitude: longitude, for: .open(device)) else { return }

        pendingDevice = nil
        isBusy = true
        status = "Sending open command…"
        defer { isBusy = false }

        do {
            _ = try await requestWithSessionRetry { [client] token in
                try await client.postJSON(
                    path: "GateAccess/open",
                    body: ["deviceID": device.id, "facilityId": requestFacilityID, "cardNumber": requestGateCode],
                    token: token
                )
            }
            saveAsSiriTarget(device)
            status = "Open command accepted for \(device.description)."
        } catch {
            present(error: error, fallback: "Open command failed: \(error.localizedDescription)")
        }
    }

    private func bootstrapAccount() async {
        isBusy = true
        var shouldDiscover = false
        defer {
            isBusy = false
            if shouldDiscover {
                discoverDevices()
            }
        }

        do {
            // OAuth establishes the B2C identity; LoginToken exchanges that
            // identity for CubeSmart's tenant-bearing profile. Auth/register
            // is the account-registration endpoint and returns no tenant list.
            let profile = try await requestWithSessionRetry { [client] token in
                try await client.postJSON(path: "Auth/LoginToken", body: [:], token: token)
            }
            let tenantRequests = CubeSmartJSON.tenantLedgerRequests(from: profile)
            guard !tenantRequests.isEmpty else {
                _ = applyAccesses([])
                status = "Signed in, but the account profile did not include any tenant records."
                return
            }

            let ledgerResponse = try await requestWithSessionRetry { [client] token in
                try await client.postJSON(
                    path: "Hive/tenants/ledgers",
                    body: tenantRequests,
                    token: token
                )
            }
            guard signedIn else { return }
            shouldDiscover = applyAccesses(CubeSmartJSON.accountAccesses(from: ledgerResponse))
        } catch {
            present(error: error, fallback: "Signed in locally; account profile bootstrap failed: \(error.localizedDescription)")
        }
    }

    // Never carry a previous facility's coordinates or Siri target into a new selection.
    private func resetGateSelection() {
        pendingLocationAction = nil
        pendingDevice = nil
        devices = []
        preferredDeviceID = nil
        KeychainStore.clearGateContext()
    }

    func applyAccesses(_ accesses: [AccountAccess]) -> Bool {
        let first = accesses.first
        facilityID = first?.facilityID ?? ""
        gateCode = first?.gateCode ?? ""
        facilityLatitude = first?.latitude
        facilityLongitude = first?.longitude
        canSetFacilityLocation = accesses.count == 1 && accountAccessLoaded && !facilityLocationLoaded
        if canSetFacilityLocation {
            let saved = KeychainStore.facilityLocation(for: facilityID)
            facilityLatitude = saved?.latitude
            facilityLongitude = saved?.longitude
        } else if facilityLocationLoaded {
            KeychainStore.clearFacilityLocation()
        }

        guard accountAccessLoaded, facilityLocationLoaded else {
            resetGateSelection()
            status = !accountAccessLoaded ? "No gate access found for this account."
                : canSetFacilityLocation ? "Set your facility location to find your gate."
                : "Multiple access records found. CubeSmart must supply the facility location."
            return false
        }
        if let saved = KeychainStore.loadGateContext(),
           saved.facilityID != facilityID || saved.gateCode != gateCode ||
           saved.facilityLatitude != facilityLatitude || saved.facilityLongitude != facilityLongitude {
            resetGateSelection()
        }
        status = "Gate access loaded. Getting the current location…"
        return true
    }

    func saveFacilityLocation(_ location: FacilityLocation) -> Bool {
        guard signedIn, !isBusy, canSetFacilityLocation, location.facilityID == facilityID,
              KeychainStore.saveFacilityLocation(location) else { return false }
        resetGateSelection()
        facilityLatitude = location.latitude
        facilityLongitude = location.longitude
        status = "Location saved. Finding access points…"
        discoverDevices()
        return true
    }

    private func activateCurrentSession() async -> OAuthSession? {
        guard let savedSession = session ?? KeychainStore.loadSession(),
              !savedSession.gatewayToken.isEmpty else {
            requireVisibleLogin(message: "CubeSmart session is unavailable. Sign in again.")
            return nil
        }
        return await activateSession(savedSession)
    }

    private func activateSession(_ candidate: OAuthSession) async -> OAuthSession? {
        guard !candidate.gatewayToken.isEmpty else {
            requireVisibleLogin(message: "CubeSmart session is unavailable. Sign in again.")
            return nil
        }

        if !candidate.isExpired {
            session = candidate
            signedIn = true
            sessionRefreshable = candidate.refreshToken != nil
            // This also migrates the legacy implicit-flow token into the
            // structured device-only OAuthSession record.
            do {
                try KeychainStore.saveSession(candidate)
            } catch {
                sessionDiagnostics = "The saved session could not be retained: \(error.localizedDescription)"
                requireVisibleLogin(message: "This device could not retain the CubeSmart session. Sign in again.")
                return nil
            }
            return candidate
        }

        guard candidate.refreshToken != nil else {
            requireVisibleLogin(
                message: "The saved CubeSmart session expired. Trying saved CubeSmart sign-in silently…",
                useSilentReauth: true
            )
            return nil
        }

        status = "Refreshing the saved CubeSmart session…"
        do {
            let refreshed = try await client.refresh(candidate)
            try KeychainStore.saveSession(refreshed)
            session = refreshed
            signedIn = true
            sessionRefreshable = refreshed.refreshToken != nil
            sessionDiagnostics = "\(refreshed.diagnosticSummary); refresh succeeded and Keychain save succeeded; background: \(CubeSmartBackgroundRefresh.lastScheduleStatus)"
            return refreshed
        } catch {
            lastAuthenticationDiagnostic = "Session refresh failed: \(sanitizedOAuthText(error.localizedDescription) ?? "unknown refresh error")"
            if let cubeError = error as? CubeSmartError, cubeError.isRefreshRejected {
                requireVisibleLogin(message: "CubeSmart session refresh was not accepted. Sign in again.")
            } else {
                status = "CubeSmart session refresh could not be completed right now. The saved session was kept; try again when online."
            }
            return nil
        }
    }

    private func refreshForRetry(_ candidate: OAuthSession) async -> OAuthSession? {
        guard candidate.refreshToken != nil else {
            requireVisibleLogin(
                message: "CubeSmart rejected the saved session. Trying saved CubeSmart sign-in silently…",
                useSilentReauth: true
            )
            return nil
        }

        status = "Refreshing the CubeSmart session after an authorization response…"
        do {
            let refreshed = try await client.refresh(candidate)
            try KeychainStore.saveSession(refreshed)
            session = refreshed
            signedIn = true
            sessionRefreshable = refreshed.refreshToken != nil
            sessionDiagnostics = "\(refreshed.diagnosticSummary); refresh-after-401/403 succeeded and Keychain save succeeded; background: \(CubeSmartBackgroundRefresh.lastScheduleStatus)"
            return refreshed
        } catch {
            lastAuthenticationDiagnostic = "Refresh after an authorization response failed: \(sanitizedOAuthText(error.localizedDescription) ?? "unknown refresh error")"
            if let cubeError = error as? CubeSmartError, cubeError.isRefreshRejected {
                requireVisibleLogin(message: "CubeSmart session refresh was not accepted. Sign in again.")
            } else {
                status = "CubeSmart session refresh could not be completed right now. The saved session was kept; try again when online."
            }
            return nil
        }
    }

    private func requestWithSessionRetry(
        _ operation: @escaping (String) async throws -> Any
    ) async throws -> Any {
        guard let activeSession = await activateCurrentSession() else {
            throw CubeSmartError.sessionUnavailable
        }

        do {
            return try await operation(activeSession.gatewayToken)
        } catch let error as CubeSmartError where error.isAuthorizationFailure {
            // Exactly one refresh and retry is allowed for each request.
            guard let refreshedSession = await refreshForRetry(activeSession) else {
                throw CubeSmartError.sessionUnavailable
            }
            return try await operation(refreshedSession.gatewayToken)
        }
    }

    @discardableResult
    private func saveAsSiriTarget(_ device: AccessDevice) -> Bool {
        let requestFacilityID = facilityID.trimmingCharacters(in: .whitespacesAndNewlines)
        let requestGateCode = gateCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !requestFacilityID.isEmpty,
              !requestGateCode.isEmpty,
              let latitude = facilityLatitude,
              let longitude = facilityLongitude else { return false }

        let saved = KeychainStore.saveGateContext(GateContext(
            facilityID: requestFacilityID,
            gateCode: requestGateCode,
            facilityLatitude: latitude,
            facilityLongitude: longitude,
            deviceID: device.id,
            deviceDescription: device.description
        ))
        guard saved else {
            status = "The selected access point could not be retained securely on this device."
            return false
        }
        preferredDeviceID = device.id
        return true
    }

    private func configureSiriTarget(from loadedDevices: [AccessDevice]) {
        guard !loadedDevices.isEmpty else { return }

        if let existing = KeychainStore.loadGateContext(),
           existing.facilityID == facilityID,
           let matched = loadedDevices.first(where: { $0.id == existing.deviceID }) {
            saveAsSiriTarget(matched)
            return
        }

        if loadedDevices.count == 1, let onlyDevice = loadedDevices.first {
            saveAsSiriTarget(onlyDevice)
            return
        }

        let likelyEntrances = loadedDevices.filter { device in
            let name = device.description.lowercased()
            let looksLikeEntrance = name.contains("gate") || name.contains("entrance") || name.contains("entry")
            return looksLikeEntrance && !name.contains("exit")
        }
        if likelyEntrances.count == 1, let entrance = likelyEntrances.first {
            saveAsSiriTarget(entrance)
            return
        }

        preferredDeviceID = nil
    }

    private func restoreSavedGateContext() {
        guard signedIn,
              KeychainStore.migrateGateContextForLockedSiri(),
              let context = KeychainStore.loadGateContext() else { return }

        facilityID = context.facilityID
        gateCode = context.gateCode
        facilityLatitude = context.facilityLatitude
        facilityLongitude = context.facilityLongitude
        preferredDeviceID = context.deviceID

        if !devices.contains(where: { $0.id == context.deviceID }) {
            devices.insert(
                AccessDevice(id: context.deviceID, description: context.deviceDescription),
                at: 0
            )
        }
    }

    private func preferredDeviceStatus(for device: AccessDevice) -> String {
        if session?.refreshToken == nil {
            return "Ready. Siri will open \(device.description). Saved sign-in will be tried silently when this session expires."
        }
        return "Ready. Siri will open \(device.description)."
    }

    private func requireNearbyLocation(
        latitude: Double,
        longitude: Double,
        for action: PendingLocationAction
    ) -> Bool {
        if let nearby = locationGate.isWithinTenMiles(latitude: latitude, longitude: longitude) {
            pendingLocationAction = nil
            if !nearby {
                status = "The current phone location is outside the 10-mile access radius."
            }
            return nearby
        }

        pendingLocationAction = action
        switch locationGate.prepareCurrentLocation() {
        case .ready:
            guard let nearby = locationGate.isWithinTenMiles(latitude: latitude, longitude: longitude) else {
                pendingLocationAction = nil
                status = "A current phone location was not available."
                return false
            }
            pendingLocationAction = nil
            if !nearby {
                status = "The current phone location is outside the 10-mile access radius."
            }
            return nearby
        case .waitingForAuthorization:
            status = "Allow location access. Gate discovery will continue automatically."
        case .waitingForLocation:
            status = "Getting the current phone location…"
        case .denied:
            pendingLocationAction = nil
            status = "Location access is off. Enable it in Settings to use gate access."
        case .unavailable:
            pendingLocationAction = nil
            status = "Location services are unavailable on this device."
        }
        return false
    }

    private func resumePendingLocationAction() {
        guard let action = pendingLocationAction else { return }
        pendingLocationAction = nil
        switch action {
        case .discover:
            discoverDevices()
        case let .open(device):
            open(device)
        }
    }

    private func locationAuthorizationDidChange(_ authorizationStatus: CLAuthorizationStatus) {
        locationAuthorizationStatus = authorizationStatus
        guard pendingLocationAction != nil else { return }
        switch authorizationStatus {
        case .authorizedAlways, .authorizedWhenInUse:
            status = "Getting the current phone location…"
        case .denied, .restricted:
            pendingLocationAction = nil
            status = "Location access is off. Enable it in Settings to use gate access."
        case .notDetermined:
            break
        @unknown default:
            pendingLocationAction = nil
            status = "Location authorization is unavailable."
        }
    }

    private func locationRequestFailed(_ error: Error) {
        guard pendingLocationAction != nil else { return }
        pendingLocationAction = nil
        status = "A current location was not available. On the simulator, choose Features > Location; on iPhone, check Location Services."
    }

    private func requireVisibleLogin(message: String, useSilentReauth: Bool = false) {
        silentLoginFallbackTask?.cancel()
        silentLoginFallbackTask = nil
        CubeSmartSystemAuthSession.shared.cancel()
        KeychainStore.clearSession()
        session = nil
        signedIn = false
        sessionRefreshable = false
        sessionDiagnostics = "No active OAuth session; waiting for sign-in."
        isSilentLogin = false
        devices = []
        pendingDevice = nil
        preferredDeviceID = nil
        canSetFacilityLocation = false
        facilityID = ""
        gateCode = ""
        facilityLatitude = nil
        facilityLongitude = nil
        isBusy = false
        startLogin(
            mode: useSilentReauth ? .silentImplicit : .authorizationCode,
            statusMessage: message
        )
    }

    private func present(error: Error, fallback: String) {
        if let cubeError = error as? CubeSmartError {
            if cubeError.isAuthorizationFailure {
                requireVisibleLogin(
                    message: "CubeSmart rejected the saved session. Continuing with visible sign-in…",
                    useSilentReauth: cubeError.isAuthorizationFailure && session?.refreshToken == nil
                )
                return
            }
            if case .sessionUnavailable = cubeError {
                return
            }
        }
        status = fallback
    }

    private func isAuthCallback(_ url: URL) -> Bool {
        let configured = CubeSmartConfig.redirectURI
        let configuredPath = configured.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let urlPath = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let configuredMatch = url.scheme == configured.scheme &&
            url.host == configured.host &&
            urlPath == configuredPath
        let customMatch = url.scheme == CubeSmartConfig.customRedirectURI.scheme &&
            url.host == CubeSmartConfig.customRedirectURI.host
        return configuredMatch || customMatch
    }

    private func parseCallbackValues(_ url: URL) -> [String: String] {
        var values: [String: String] = [:]
        if let queryItems = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems {
            for item in queryItems {
                if let value = item.value {
                    values[item.name] = value
                }
            }
        }
        values.merge(parseKeyValueList(url.fragment ?? "")) { _, newValue in newValue }
        return values
    }

    private func parseKeyValueList(_ value: String) -> [String: String] {
        value.split(separator: "&").reduce(into: [:]) { result, item in
            let pieces = item.split(separator: "=", maxSplits: 1).map(String.init)
            guard pieces.count == 2 else { return }
            let key = pieces[0].removingPercentEncoding ?? pieces[0]
            let decodedValue = pieces[1].replacingOccurrences(of: "+", with: " ")
            let decoded = decodedValue.removingPercentEncoding ?? decodedValue
            result[key] = decoded
        }
    }
}

struct ContentView: View {
    @StateObject private var store = GateStore()
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingDetails = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if store.signedIn {
                    signedInHome
                } else {
                    signedOutHome
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 20)
            .padding(.top, 12)
            .padding(.bottom, 20)
            .navigationTitle("CubeSmarter")
            .toolbar {
                if store.signedIn {
                    ToolbarItemGroup(placement: .topBarTrailing) {
                        Button("Refresh", systemImage: "arrow.clockwise") { store.refreshAccount() }
                            .disabled(store.isBusy)
                        Button("Details", systemImage: "ellipsis.circle") {
                            showingDetails = true
                        }
                    }
                }
            }
            .sheet(isPresented: $showingDetails) {
                detailsSheet
            }
            .sheet(isPresented: $store.showingAuth) {
                NavigationStack {
                    Group {
                        if let authorizeURL = store.authorizeURL {
                            if store.isSilentLogin {
                                ZStack {
                                    CubeSmartAuthWebView(
                                        authorizeURL: authorizeURL,
                                        onCallback: store.handleAuthCallback
                                    )
                                    .frame(width: 1, height: 1)
                                    .opacity(0.01)

                                    ProgressView("Restoring CubeSmart sign-in…")
                                        .padding()
                                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                                }
                                .ignoresSafeArea(edges: .bottom)
                            } else {
                                CubeSmartAuthWebView(
                                    authorizeURL: authorizeURL,
                                    onCallback: store.handleAuthCallback
                                )
                                .ignoresSafeArea(edges: .bottom)
                            }
                        }
                    }
                    .navigationTitle("CubeSmart sign-in")
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Cancel") { store.cancelLogin() }
                        }
                    }
                }
            }
            .alert(item: $store.pendingDevice) { device in
                Alert(
                    title: Text("Open \(device.description)"),
                    message: Text("Send the open command to this access point?"),
                    primaryButton: .default(Text("Open")) { store.open(device) },
                    secondaryButton: .cancel()
                )
            }
            .onOpenURL { store.handleAuthCallback($0) }
            .onChange(of: scenePhase) { _, newPhase in
                guard newPhase == .active else { return }
                Task { await store.refreshForActivation() }
            }
            .task { await store.restoreSession() }
        }
    }

    @ViewBuilder
    private var signedInHome: some View {
        if store.canSetFacilityLocation && !store.facilityLocationLoaded {
            compactMessageCard(
                title: "Where is your CubeSmart?",
                message: "CubeSmart didn’t include the facility location. Add it once so Parking can check when you’re nearby.",
                systemImage: "mappin.and.ellipse"
            )
            FacilityLocationButton(store: store)
                .buttonStyle(.borderedProminent)
        } else if let preferredDevice = store.preferredDevice {
            VStack(spacing: 14) {
                gateCard(for: preferredDevice)
                if !store.handsFreeLocationReady {
                    handsFreeLocationPrompt
                }
                if store.devices.count > 1 {
                    Button {
                        showingDetails = true
                    } label: {
                        Label("\(store.devices.count) access points", systemImage: "list.bullet")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }
                statusLine
            }
        } else if store.isBusy {
            compactMessageCard(
                title: "Loading gate access",
                message: "Your saved access is being restored.",
                systemImage: "arrow.triangle.2.circlepath"
            )
        } else {
            VStack(spacing: 14) {
                compactMessageCard(
                    title: "Gate access not ready",
                    message: "Refresh to load your saved access point.",
                    systemImage: "key.slash"
                )
                Button {
                    store.refreshAccount()
                } label: {
                    Label("Refresh access", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
                statusLine
            }
        }
    }

    private var signedOutHome: some View {
        VStack(spacing: 18) {
            Image(systemName: "parkingsign.circle.fill")
                .font(.system(size: 56))
                .foregroundStyle(.tint)
            VStack(spacing: 6) {
                Text("Gate access")
                    .font(.title2.bold())
                Text("Sign in once, then open the gate by touch or Siri.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            Button {
                store.beginBrowserLogin()
            } label: {
                Label("Sign in securely", systemImage: "person.crop.circle.badge.checkmark")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)

            Menu {
                Button("Use the in-app sign-in page") { store.beginLogin() }
            } label: {
                Label("Other sign-in options", systemImage: "ellipsis.circle")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)

            if let lastAuthenticationDiagnostic = store.lastAuthenticationDiagnostic {
                Text(lastAuthenticationDiagnostic)
                    .font(.footnote)
                    .foregroundStyle(.orange)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(24)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
    }

    private func gateCard(for device: AccessDevice) -> some View {
        VStack(spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "lock.open.fill")
                    .font(.title2)
                    .foregroundStyle(.tint)
                    .frame(width: 46, height: 46)
                    .background(Color.accentColor.opacity(0.12), in: Circle())

                VStack(alignment: .leading, spacing: 4) {
                    Text("Gate ready")
                        .font(.title3.bold())
                    Text(device.description)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer(minLength: 0)
            }

            Button {
                store.pendingDevice = device
            } label: {
                Label("Open gate", systemImage: "lock.open.fill")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(store.isBusy)

            Text("Hey Siri, open the parking gate.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding(20)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
    }

    private func compactMessageCard(
        title: String,
        message: String,
        systemImage: String
    ) -> some View {
        VStack(spacing: 12) {
            Image(systemName: systemImage)
                .font(.title)
                .foregroundStyle(.tint)
            Text(title)
                .font(.title3.bold())
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
    }

    private var handsFreeLocationPrompt: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(store.handsFreeLocationSummary, systemImage: "location.slash")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.orange)

            if store.locationAuthorizationStatus == .denied ||
                store.locationAuthorizationStatus == .restricted {
                Link(destination: URL(string: UIApplication.openSettingsURLString)!) {
                    Label("Open Settings", systemImage: "arrow.up.right.square")
                        .font(.footnote)
                }
            } else {
                Button {
                    store.requestHandsFreeLocationAccess()
                } label: {
                    Label("Enable hands-free location", systemImage: "location.fill")
                        .font(.footnote)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var statusLine: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(store.isBusy ? Color.orange : Color.secondary)
                .frame(width: 7, height: 7)
            Text(store.status)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var detailsSheet: some View {
        NavigationStack {
            List {
                Section("Gate") {
                    LabeledContent("Access", value: store.accountAccessLoaded ? "Loaded" : "Not loaded")
                    if store.canSetFacilityLocation {
                        FacilityLocationButton(store: store)
                    } else {
                        LabeledContent("Facility location", value: store.facilityLocationLoaded ? "Loaded" : "Unavailable")
                    }
                    if let preferredDevice = store.preferredDevice {
                        Label("Siri target: \(preferredDevice.description)", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    }
                }

                Section("Hands-free Siri") {
                    Label(
                        store.handsFreeLocationSummary,
                        systemImage: store.handsFreeLocationReady ? "location.fill" : "location.slash"
                    )
                    Text("Also enable Siri on the Lock Screen in Settings → Apple Intelligence & Siri → Allow Siri When Locked, and under Face ID & Passcode → Allow Access When Locked → Siri.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if !store.handsFreeLocationReady {
                        if store.locationAuthorizationStatus == .denied ||
                            store.locationAuthorizationStatus == .restricted {
                            Link(destination: URL(string: UIApplication.openSettingsURLString)!) {
                                Label("Open Location Settings", systemImage: "arrow.up.right.square")
                            }
                        } else {
                            Button("Enable Always location") {
                                store.requestHandsFreeLocationAccess()
                            }
                        }
                    }
                    Text("Locked-phone Siri runs in the background and verifies the 10-mile safety boundary immediately before sending the command.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("Access points") {
                    if store.devices.isEmpty {
                        Text("No access points are loaded.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.devices) { device in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(device.description)
                                    Spacer(minLength: 8)
                                    if store.preferredDeviceID == device.id {
                                        Label("Siri", systemImage: "checkmark.circle.fill")
                                            .font(.caption)
                                            .foregroundStyle(.green)
                                    }
                                }
                                HStack(spacing: 12) {
                                    if store.preferredDeviceID != device.id {
                                        Button("Use for Siri") {
                                            store.useForSiri(device)
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                    Button("Open") {
                                        showingDetails = false
                                        store.pendingDevice = device
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(store.isBusy)
                                }
                            }
                        }
                    }
                }

                Section("Session") {
                    Label("Signed in on this device", systemImage: "checkmark.circle.fill")
                    Text(store.sessionRetentionDescription)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text(store.sessionDiagnostics)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if let lastAuthenticationDiagnostic = store.lastAuthenticationDiagnostic {
                        Text(lastAuthenticationDiagnostic)
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
#if DEBUG
                    Button("Test saved-session renewal") { store.testSavedSessionRenewal() }
                        .disabled(store.isBusy || !store.sessionRefreshable)
                    Text("Development check only; it never calls a gate endpoint.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
#endif
                }

                Section("Status") {
                    Text(store.status)
                        .font(.footnote)
                }

                Section {
                    Button("Sign out locally", role: .destructive) {
                        showingDetails = false
                        store.signOut()
                    }
                }
            }
            .navigationTitle("Details")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showingDetails = false }
                }
            }
        }
    }
}

// Setup needs a fresh foreground fix, never the saved location used by Siri.
@MainActor
private final class FacilityLocator: NSObject, ObservableObject, @preconcurrency CLLocationManagerDelegate {
    @Published private(set) var locating = false
    @Published private(set) var error: String?
    private var manager: CLLocationManager?
    private var completion: ((String) -> Void)?
    private var timeout: Task<Void, Never>?

    func locate(_ completion: @escaping (String) -> Void) {
        cancel()
        self.completion = completion
        locating = true
        let manager = CLLocationManager()
        self.manager = manager
        manager.desiredAccuracy = kCLLocationAccuracyBest
        manager.delegate = self
        // Core Location delivers the current authorization state to a new delegate.
        timeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(25))
            guard !Task.isCancelled else { return }
            self?.fail()
        }
    }

    func cancel() {
        timeout?.cancel()
        manager?.delegate = nil
        manager = nil
        completion = nil
        locating = false
        error = nil
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        guard manager === self.manager else { return }
        switch manager.authorizationStatus {
        case .notDetermined:
            manager.requestWhenInUseAuthorization()
        case .authorizedAlways, .authorizedWhenInUse:
            manager.requestLocation()
        default:
            cancel()
            error = "Allow location access in Settings or paste the facility coordinates below."
        }
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard manager === self.manager else { return }
        guard let fix = locations.last, CLLocationCoordinate2DIsValid(fix.coordinate),
              (0...100).contains(fix.horizontalAccuracy),
              abs(fix.timestamp.timeIntervalSinceNow) <= 30 else {
            fail()
            return
        }
        let callback = completion
        cancel()
        callback?("\(fix.coordinate.latitude), \(fix.coordinate.longitude)")
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        guard manager === self.manager else { return }
        fail()
    }

    private func fail() {
        cancel()
        error = "Couldn’t get a precise location. Try again outdoors or paste the facility coordinates below."
    }
}

private struct FacilityLocationButton: View {
    @StateObject private var locator = FacilityLocator()
    @ObservedObject var store: GateStore
    @State private var editing = false
    @State private var coordinates = ""
    @State private var facilityID = ""
    @State private var failed = false

    var body: some View {
        Button(store.facilityLocationLoaded ? "Edit facility location" : "Set facility location") {
            facilityID = store.facilityID
            if let lat = store.facilityLatitude, let lon = store.facilityLongitude {
                coordinates = "\(lat), \(lon)"
            } else {
                coordinates = ""
            }
            failed = false
            editing = true
        }
        .disabled(store.isBusy)
        .sheet(isPresented: $editing) {
            NavigationStack {
                Form {
                    Section {
                        Button {
                            failed = false
                            locator.locate { coordinates = $0 }
                        } label: {
                            if locator.locating {
                                HStack {
                                    ProgressView()
                                    Text("Finding your location…")
                                }
                            } else {
                                Label("Use my current location", systemImage: "location.fill")
                            }
                        }
                        .disabled(locator.locating)
                        if let error = locator.error {
                            Text(error).foregroundStyle(.secondary)
                        }
                    } footer: {
                        Text("Use this only while you’re at your CubeSmart gate. Tap Save location to confirm.")
                    }
                    Section {
                        TextField("Latitude, longitude", text: $coordinates)
                            .keyboardType(.numbersAndPunctuation)
                            .autocorrectionDisabled()
                            .accessibilityLabel("Latitude, longitude")
                            .disabled(locator.locating)
                    } footer: {
                        Text("Away from the gate? Paste its latitude and longitude from a map, separated by a comma.")
                    }
                    let location = FacilityLocation(facilityID: facilityID, coordinates: coordinates)
                    if !coordinates.isEmpty && location == nil {
                        Text("Enter latitude from −90 to 90 and longitude from −180 to 180, separated by a comma.")
                            .foregroundStyle(.red)
                    }
                    if failed {
                        Text("Couldn’t save this location. Close this sheet and try again.")
                            .foregroundStyle(.red)
                    }
                    Button("Save location") {
                        guard let location else { return }
                        if store.saveFacilityLocation(location) {
                            editing = false
                        } else {
                            failed = true
                        }
                    }
                    .disabled(locator.locating || location == nil || store.isBusy || facilityID != store.facilityID)
                }
                .navigationTitle("Facility location")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { editing = false }
                    }
                }
            }
            .onDisappear { locator.cancel() }
        }
    }
}

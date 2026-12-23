@preconcurrency import CoreLocation
import Combine
import CryptoKit
import Foundation
import Security

enum CubeSmartConfig {
    static let gatewayBaseURL = URL(string: "https://mobileappgateway.appdev.cubesmart.com/v2/")!
    static let authorizeEndpoint = URL(string: "https://cubesmartb2c.b2clogin.com/cubesmartb2c.onmicrosoft.com/oauth2/v2.0/authorize")!
    private static let tokenEndpointBase = URL(string: "https://cubesmartb2c.b2clogin.com/cubesmartb2c.onmicrosoft.com/oauth2/v2.0/token")!
    static let clientID = "163e220d-baef-4b6d-863a-41b0749d9876"
    static let policy = "B2C_1_conusumer_mobile_sign_in"
    static let redirectURI = URL(string: "https://cubesmart.app/auth")!
    static let customRedirectURI = URL(string: "cubesmartmobile://auth")!
    static let authorizationScope = "openid offline_access"

    static var tokenEndpoint: URL {
        var components = URLComponents(url: tokenEndpointBase, resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "p", value: policy)]
        return components.url!
    }
}

enum CubeSmartError: LocalizedError {
    case invalidResponse
    case http(Int)
    case tokenExchangeFailed(status: Int, code: String?, description: String?)
    case malformedCallback
    case sessionUnavailable

    var isAuthorizationFailure: Bool {
        guard case let .http(status) = self else { return false }
        return status == 401 || status == 403
    }

    var isRefreshRejected: Bool {
        guard case let .tokenExchangeFailed(status, _, _) = self else { return false }
        return status == 400 || status == 401 || status == 403
    }

    var errorDescription: String? {
        switch self {
        case .invalidResponse:
            return "Invalid CubeSmart response."
        case let .http(status):
            return "CubeSmart request returned HTTP \(status)."
        case let .tokenExchangeFailed(status, code, description):
            let detail = [code, description]
                .compactMap { $0 }
                .joined(separator: ": ")
            if detail.isEmpty {
                return "CubeSmart OAuth token exchange failed (HTTP \(status))."
            }
            return "CubeSmart OAuth token exchange failed (HTTP \(status)): \(detail)"
        case .malformedCallback:
            return "CubeSmart sign-in did not return a usable token."
        case .sessionUnavailable:
            return "The saved CubeSmart session is unavailable."
        }
    }
}

enum OAuthSessionFlow: String, Codable, Sendable {
    case authorizationCode
    case legacyImplicit

    var displayName: String {
        switch self {
        case .authorizationCode:
            return "authorization-code + PKCE"
        case .legacyImplicit:
            return "legacy implicit"
        }
    }
}

struct AccessDevice: Identifiable, Hashable {
    let id: String
    let description: String
}

struct GateContext: Hashable, Sendable {
    let facilityID: String
    let gateCode: String
    let facilityLatitude: Double
    let facilityLongitude: Double
    let deviceID: String
    let deviceDescription: String
}

struct AccountAccess: Hashable {
    let facilityID: String
    let gateCode: String
    let latitude: Double?
    let longitude: Double?
}

struct OAuthSession: Codable, Sendable {
    let gatewayToken: String
    let refreshToken: String?
    let expiresAt: Date?
    let flow: OAuthSessionFlow?

    init(
        gatewayToken: String,
        refreshToken: String? = nil,
        expiresAt: Date? = nil,
        flow: OAuthSessionFlow? = nil
    ) {
        self.gatewayToken = gatewayToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.flow = flow
    }

    var isExpired: Bool {
        guard let expiresAt else { return TokenInspector.isExpired(gatewayToken) }
        return Date().addingTimeInterval(60) >= expiresAt
    }

    var diagnosticSummary: String {
        let flowDescription = flow?.displayName ?? "unclassified saved session"
        let refreshDescription = refreshToken == nil ? "refresh token absent" : "refresh token present"
        let expiryDescription: String
        if let expiresAt {
            expiryDescription = ISO8601DateFormatter().string(from: expiresAt)
        } else {
            expiryDescription = "expiry unavailable"
        }
        return "\(flowDescription); \(refreshDescription); token expiry \(expiryDescription)"
    }
}

struct PKCEPair: Sendable {
    let verifier: String
    let challenge: String

    static func make() -> PKCEPair {
        var bytes = [UInt8](repeating: 0, count: 32)
        precondition(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess)
        let verifier = Data(bytes).base64URLString
        let digest = SHA256.hash(data: Data(verifier.utf8))
        let challenge = Data(digest).base64URLString
        return PKCEPair(verifier: verifier, challenge: challenge)
    }
}

struct CubeSmartClient {
    func authorizationURL(
        state: String,
        nonce: String,
        codeChallenge: String,
        redirectURI: URL = CubeSmartConfig.redirectURI
    ) -> URL {
        authorizationURL(
            state: state,
            nonce: nonce,
            responseType: "code",
            responseMode: "query",
            scope: CubeSmartConfig.authorizationScope,
            codeChallenge: codeChallenge,
            prompt: nil,
            redirectURI: redirectURI
        )
    }

    func legacyImplicitAuthorizationURL(
        state: String,
        nonce: String,
        prompt: String? = nil,
        redirectURI: URL = CubeSmartConfig.redirectURI
    ) -> URL {
        authorizationURL(
            state: state,
            nonce: nonce,
            responseType: "id_token",
            responseMode: "fragment",
            scope: "openid",
            codeChallenge: nil,
            prompt: prompt,
            redirectURI: redirectURI
        )
    }

    func silentImplicitAuthorizationURL(state: String, nonce: String) -> URL {
        legacyImplicitAuthorizationURL(state: state, nonce: nonce, prompt: "none")
    }

    private func authorizationURL(
        state: String,
        nonce: String,
        responseType: String,
        responseMode: String,
        scope: String,
        codeChallenge: String?,
        prompt: String?,
        redirectURI: URL
    ) -> URL {
        var components = URLComponents(url: CubeSmartConfig.authorizeEndpoint, resolvingAgainstBaseURL: false)!
        var queryItems = [
            URLQueryItem(name: "p", value: CubeSmartConfig.policy),
            URLQueryItem(name: "client_id", value: CubeSmartConfig.clientID),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "scope", value: scope),
            URLQueryItem(name: "response_type", value: responseType),
            URLQueryItem(name: "response_mode", value: responseMode),
            URLQueryItem(name: "state", value: state)
        ]
        if let codeChallenge {
            queryItems.append(URLQueryItem(name: "code_challenge", value: codeChallenge))
            queryItems.append(URLQueryItem(name: "code_challenge_method", value: "S256"))
        }
        if let prompt {
            queryItems.append(URLQueryItem(name: "prompt", value: prompt))
        }
        components.queryItems = queryItems
        return components.url!
    }

    func exchangeCode(
        _ code: String,
        codeVerifier: String,
        redirectURI: URL = CubeSmartConfig.redirectURI
    ) async throws -> OAuthSession {
        try await requestToken([
            "grant_type": "authorization_code",
            "client_id": CubeSmartConfig.clientID,
            "scope": CubeSmartConfig.authorizationScope,
            "code": code,
            "redirect_uri": redirectURI.absoluteString,
            "code_verifier": codeVerifier
        ], flow: .authorizationCode)
    }

    func refresh(_ session: OAuthSession) async throws -> OAuthSession {
        guard let refreshToken = session.refreshToken, !refreshToken.isEmpty else {
            throw CubeSmartError.sessionUnavailable
        }
        return try await requestToken([
            "grant_type": "refresh_token",
            "client_id": CubeSmartConfig.clientID,
            "scope": CubeSmartConfig.authorizationScope,
            "refresh_token": refreshToken
        ],
        fallbackRefreshToken: refreshToken,
        flow: session.flow ?? .authorizationCode
        )
    }

    func postJSON(path: String, body: Any, token: String) async throws -> Any {
        guard let url = URL(string: path, relativeTo: CubeSmartConfig.gatewayBaseURL)?.absoluteURL else {
            throw CubeSmartError.invalidResponse
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw CubeSmartError.invalidResponse
        }
        guard (200...299).contains(httpResponse.statusCode) else {
            throw CubeSmartError.http(httpResponse.statusCode)
        }
        guard !data.isEmpty else { return NSNull() }
        return try JSONSerialization.jsonObject(with: data)
    }

    private func requestToken(
        _ fields: [String: String],
        fallbackRefreshToken: String? = nil,
        flow: OAuthSessionFlow
    ) async throws -> OAuthSession {
        var request = URLRequest(url: CubeSmartConfig.tokenEndpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 15
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = fields
            .map { key, value in
                "\(key.formURLEncoded)=\(value.formURLEncoded)"
            }
            .joined(separator: "&")
            .data(using: .utf8)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw CubeSmartError.invalidResponse
        }
        guard (200...299).contains(httpResponse.statusCode) else {
            let failure = tokenFailure(from: data)
            throw CubeSmartError.tokenExchangeFailed(
                status: httpResponse.statusCode,
                code: failure.code,
                description: failure.description
            )
        }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CubeSmartError.invalidResponse
        }
        guard let gatewayToken = (object["id_token"] as? String) ?? (object["access_token"] as? String),
              !gatewayToken.isEmpty else {
            throw CubeSmartError.malformedCallback
        }

        let refreshToken = (object["refresh_token"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? fallbackRefreshToken
        let expiresAt: Date?
        if let expiresIn = object["expires_in"] as? NSNumber {
            expiresAt = Date().addingTimeInterval(expiresIn.doubleValue)
        } else if let expiresIn = object["expires_in"] as? String,
                  let seconds = Double(expiresIn) {
            expiresAt = Date().addingTimeInterval(seconds)
        } else {
            expiresAt = TokenInspector.expirationDate(of: gatewayToken)
        }
        return OAuthSession(
            gatewayToken: gatewayToken,
            refreshToken: refreshToken,
            expiresAt: expiresAt,
            flow: flow
        )
    }

    private func tokenFailure(from data: Data) -> (code: String?, description: String?) {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (nil, nil)
        }
        return (
            sanitizedOAuthText(object["error"] as? String),
            sanitizedOAuthText(object["error_description"] as? String)
        )
    }
}

func sanitizedOAuthText(_ value: String?) -> String? {
    guard let value, !value.isEmpty else { return nil }
    let flattened = value
        .split(whereSeparator: { $0.isWhitespace })
        .joined(separator: " ")
    guard !flattened.isEmpty else { return nil }
    return String(flattened.prefix(180))
}

private extension String {
    var formURLEncoded: String {
        addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed.subtracting(CharacterSet(charactersIn: "+&="))) ?? self
    }
}

private extension Data {
    var base64URLString: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }
}

enum TokenInspector {
    static func expirationDate(of token: String) -> Date? {
        let components = token.split(separator: ".")
        guard components.count >= 2 else { return nil }

        var payload = String(components[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = payload.count % 4
        if remainder != 0 {
            payload.append(String(repeating: "=", count: 4 - remainder))
        }
        guard let data = Data(base64Encoded: payload),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let expiration = object["exp"] as? NSNumber else { return nil }
        return Date(timeIntervalSince1970: expiration.doubleValue)
    }

    static func isExpired(_ token: String, leeway: TimeInterval = 60) -> Bool {
        guard let expiration = expirationDate(of: token) else { return false }
        return Date().addingTimeInterval(leeway) >= expiration
    }
}

struct FacilityLocation: Codable, Equatable {
    let facilityID: String
    let latitude: Double
    let longitude: Double

    init?(facilityID: String, coordinates: String) {
        let parts = coordinates.replacingOccurrences(of: "−", with: "-")
            .split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard !facilityID.isEmpty, parts.count == 2,
              let lat = Double(parts[0]), let lon = Double(parts[1]),
              (-90...90).contains(lat), (-180...180).contains(lon) else { return nil }
        self.facilityID = facilityID
        latitude = lat
        longitude = lon
    }
}

enum KeychainStore {
    private static let manualLocationAccount = "parking-manual-facility-location"

    static func saveFacilityLocation(_ location: FacilityLocation) -> Bool {
        guard let data = try? JSONEncoder().encode(location) else { return false }
        return saveData(data, account: manualLocationAccount) == errSecSuccess
    }

    static func facilityLocation(for facilityID: String) -> FacilityLocation? {
        guard let data = loadData(account: manualLocationAccount),
              let location = try? JSONDecoder().decode(FacilityLocation.self, from: data),
              location.facilityID == facilityID,
              (-90...90).contains(location.latitude),
              (-180...180).contains(location.longitude) else { return nil }
        return location
    }

    static func clearFacilityLocation() {
        deleteValue(account: manualLocationAccount)
    }

    private static let sessionAccount = "cubesmart-gate-oauth-session"
    private static let tokenAccount = "cubesmart-gate-id-token"
    private static let facilityIDAccount = "cubesmart-gate-facility-id"
    private static let gateCodeAccount = "cubesmart-gate-code"
    private static let facilityLatitudeAccount = "cubesmart-gate-facility-latitude"
    private static let facilityLongitudeAccount = "cubesmart-gate-facility-longitude"
    private static let deviceIDAccount = "cubesmart-gate-device-id"
    private static let deviceDescriptionAccount = "cubesmart-gate-device-description"
    private static let lastLocationLatitudeAccount = "cubesmart-gate-last-location-latitude"
    private static let lastLocationLongitudeAccount = "cubesmart-gate-last-location-longitude"
    private static let lastLocationTimestampAccount = "cubesmart-gate-last-location-timestamp"
    private static let lastLocationAccuracyAccount = "cubesmart-gate-last-location-accuracy"
    private static let service = Bundle.main.bundleIdentifier!

    static func save(_ token: String) {
        saveValue(
            token,
            account: tokenAccount,
            accessibility: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        )
    }

    static func load() -> String? {
        loadValue(account: tokenAccount)
    }

    static func saveSession(_ session: OAuthSession) throws {
        guard let data = try? JSONEncoder().encode(session) else {
            throw KeychainStoreError.encoding
        }
        // The session must be readable after the first device unlock so a
        // best-effort iOS background refresh can rotate OAuth credentials.
        // It remains device-only and is readable after the first unlock so
        // Siri can renew the session while the phone is locked.
        let status = saveData(
            data,
            account: sessionAccount,
            accessibility: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        )
        guard status == errSecSuccess else {
            throw KeychainStoreError.saveFailed(status)
        }
        deleteValue(account: tokenAccount)
        CubeSmartBackgroundRefresh.scheduleIfNeeded()
    }

    static func loadSession() -> OAuthSession? {
        if let data = loadData(account: sessionAccount),
           let session = try? JSONDecoder().decode(OAuthSession.self, from: data) {
            return session
        }
        // Migrate the original implicit-flow token without losing the user's
        // existing sign-in. It will be replaced by a refreshable session after
        // the next visible authorization-code login.
        guard let legacyToken = load() else { return nil }
        return OAuthSession(
            gatewayToken: legacyToken,
            refreshToken: nil,
            expiresAt: TokenInspector.expirationDate(of: legacyToken),
            flow: .legacyImplicit
        )
    }

    @discardableResult
    static func saveGateContext(_ context: GateContext) -> Bool {
        let accessibility = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return [
            saveValue(context.facilityID, account: facilityIDAccount, accessibility: accessibility),
            saveValue(context.gateCode, account: gateCodeAccount, accessibility: accessibility),
            saveValue(String(context.facilityLatitude), account: facilityLatitudeAccount, accessibility: accessibility),
            saveValue(String(context.facilityLongitude), account: facilityLongitudeAccount, accessibility: accessibility),
            saveValue(context.deviceID, account: deviceIDAccount, accessibility: accessibility),
            saveValue(context.deviceDescription, account: deviceDescriptionAccount, accessibility: accessibility)
        ].allSatisfy { $0 }
    }

    /// Rewrites a previously saved target with the post-first-unlock
    /// accessibility required by a locked-screen Siri invocation.
    @discardableResult
    static func migrateGateContextForLockedSiri() -> Bool {
        guard let context = loadGateContext() else { return false }
        return saveGateContext(context)
    }

    static func loadGateContext() -> GateContext? {
        guard let facilityID = loadValue(account: facilityIDAccount),
              let gateCode = loadValue(account: gateCodeAccount),
              let latitudeValue = loadValue(account: facilityLatitudeAccount),
              let longitudeValue = loadValue(account: facilityLongitudeAccount),
              let latitude = Double(latitudeValue),
              let longitude = Double(longitudeValue),
              let deviceID = loadValue(account: deviceIDAccount),
              let deviceDescription = loadValue(account: deviceDescriptionAccount) else {
            return nil
        }
        return GateContext(
            facilityID: facilityID,
            gateCode: gateCode,
            facilityLatitude: latitude,
            facilityLongitude: longitude,
            deviceID: deviceID,
            deviceDescription: deviceDescription
        )
    }

    @discardableResult
    static func saveLastLocation(_ location: CLLocation) -> Bool {
        let coordinate = location.coordinate
        guard coordinate.latitude.isFinite,
              coordinate.longitude.isFinite,
              location.timestamp.timeIntervalSince1970 > 0 else { return false }

        let accuracy = max(location.horizontalAccuracy, 0)
        let accessibility = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return [
            saveValue(String(coordinate.latitude), account: lastLocationLatitudeAccount, accessibility: accessibility),
            saveValue(String(coordinate.longitude), account: lastLocationLongitudeAccount, accessibility: accessibility),
            saveValue(String(location.timestamp.timeIntervalSince1970), account: lastLocationTimestampAccount, accessibility: accessibility),
            saveValue(String(accuracy), account: lastLocationAccuracyAccount, accessibility: accessibility)
        ].allSatisfy { $0 }
    }

    static func loadLastLocation(maxAge: TimeInterval) -> CLLocation? {
        guard let latitudeValue = loadValue(account: lastLocationLatitudeAccount),
              let longitudeValue = loadValue(account: lastLocationLongitudeAccount),
              let timestampValue = loadValue(account: lastLocationTimestampAccount),
              let latitude = Double(latitudeValue),
              let longitude = Double(longitudeValue),
              let timestamp = Double(timestampValue),
              (-90...90).contains(latitude),
              (-180...180).contains(longitude) else { return nil }

        let timestampDate = Date(timeIntervalSince1970: timestamp)
        let age = Date().timeIntervalSince(timestampDate)
        guard age >= -60, age <= maxAge else { return nil }
        let accuracy = Double(loadValue(account: lastLocationAccuracyAccount) ?? "-1") ?? -1
        return CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: latitude, longitude: longitude),
            altitude: 0,
            horizontalAccuracy: accuracy,
            verticalAccuracy: -1,
            course: -1,
            speed: -1,
            timestamp: timestampDate
        )
    }

    static func clearGateContext() {
        [
            facilityIDAccount,
            gateCodeAccount,
            facilityLatitudeAccount,
            facilityLongitudeAccount,
            deviceIDAccount,
            deviceDescriptionAccount
        ].forEach { deleteValue(account: $0) }
    }

    static func clear() {
        clearGateContext()
        clearFacilityLocation()
        [
            sessionAccount,
            tokenAccount,
            lastLocationLatitudeAccount,
            lastLocationLongitudeAccount,
            lastLocationTimestampAccount,
            lastLocationAccuracyAccount
        ].forEach { deleteValue(account: $0) }
        CubeSmartBackgroundRefresh.cancel()
    }

    static func clearSession() {
        deleteValue(account: sessionAccount)
        deleteValue(account: tokenAccount)
        CubeSmartBackgroundRefresh.cancel()
    }

    @discardableResult
    private static func saveValue(
        _ value: String,
        account: String,
        accessibility: CFString = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        return saveData(data, account: account, accessibility: accessibility) == errSecSuccess
    }

    @discardableResult
    private static func saveData(
        _ data: Data,
        account: String,
        accessibility: CFString = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ) -> OSStatus {
        let query = query(account: account)
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = accessibility
        return SecItemAdd(item as CFDictionary, nil)
    }

    private static func loadValue(account: String) -> String? {
        guard let data = loadData(account: account) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func loadData(account: String) -> Data? {
        var query = query(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return data
    }

    private static func deleteValue(account: String) {
        let query = query(account: account)
        SecItemDelete(query as CFDictionary)
    }

    private static func query(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }
}

enum KeychainStoreError: LocalizedError {
    case encoding
    case saveFailed(OSStatus)

    var errorDescription: String? {
        switch self {
        case .encoding:
            return "The CubeSmart session could not be encoded for device storage."
        case let .saveFailed(status):
            return "The CubeSmart session could not be saved to this device (Keychain status \(status))."
        }
    }
}

enum CubeSmartJSON {
    static func tenantLedgerRequests(from raw: Any) -> [[String: Any]] {
        var result: [[String: Any]] = []
        var seen = Set<String>()

        func appendTenant(_ value: Any) {
            guard let dictionary = value as? [String: Any],
                  let tenantID = firstString(dictionary, keys: ["id", "tenantId", "tenantID"]),
                  let facilityID = firstString(dictionary, keys: ["facility_id", "facilityId", "facilityID"]),
                  !tenantID.isEmpty,
                  !facilityID.isEmpty,
                  seen.insert("\(tenantID)|\(facilityID)").inserted else { return }
            result.append(["tenantID": tenantID, "facilityID": facilityID])
        }

        func visit(_ value: Any) {
            if let dictionary = value as? [String: Any] {
                if let tenants = dictionary["tenants"] {
                    if let tenantDictionary = tenants as? [String: Any],
                       let values = tenantDictionary["$values"] as? [Any] {
                        values.forEach(appendTenant)
                    } else if let values = tenants as? [Any] {
                        values.forEach(appendTenant)
                    }
                }
                dictionary.values.forEach(visit)
            } else if let array = value as? [Any] {
                array.forEach(visit)
            }
        }

        visit(raw)
        return result
    }

    static func accountAccesses(from raw: Any) -> [AccountAccess] {
        var result: [AccountAccess] = []
        var seen = Set<String>()

        var references: [String: [String: Any]] = [:]

        func collectReferences(_ value: Any) {
            if let dictionary = value as? [String: Any] {
                if let referenceID = firstString(dictionary, keys: ["$id"]), !referenceID.isEmpty {
                    references[referenceID] = dictionary
                }
                dictionary.values.forEach(collectReferences)
            } else if let array = value as? [Any] {
                array.forEach(collectReferences)
            }
        }

        func resolveDictionary(_ value: Any?) -> [String: Any]? {
            guard let dictionary = value as? [String: Any] else { return nil }
            if let reference = firstString(dictionary, keys: ["$ref"]),
               let resolved = references[reference] {
                return resolved
            }
            return dictionary
        }

        func coordinates(in value: Any?, visited: inout Set<String>) -> (Double, Double)? {
            guard let dictionary = resolveDictionary(value) else { return nil }
            if let referenceID = firstString(dictionary, keys: ["$id"]) {
                guard visited.insert(referenceID).inserted else { return nil }
            }
            if let latitude = firstDouble(dictionary, keys: ["latitude", "Latitude", "lat"]),
               let longitude = firstDouble(dictionary, keys: ["longitude", "Longitude", "lon", "lng"]),
               (-90...90).contains(latitude),
               (-180...180).contains(longitude) {
                return (latitude, longitude)
            }
            for key in ["address", "coordinates", "location", "geo", "coords"] {
                if let nested = dictionary[key],
                   let pair = coordinates(in: nested, visited: &visited) {
                    return pair
                }
            }
            return nil
        }

        collectReferences(raw)

        func visit(_ value: Any) {
            if let dictionary = value as? [String: Any] {
                let code = firstString(dictionary, keys: ["gate_access_code", "gateAccessCode"])
                if let code, !code.isEmpty {
                    let facility = resolveDictionary(dictionary["facility"])
                    let tenant = resolveDictionary(dictionary["tenant"])
                    let facilityID = firstString(dictionary, keys: ["facilityId", "facilityID", "facility_id"]) ?? {
                        facility.flatMap { firstString($0, keys: ["id", "$id", "facilityId", "facilityID", "facility_id"]) }
                            ?? tenant.flatMap { firstString($0, keys: ["facility_id", "facilityId", "facilityID", "id", "$id"]) }
                            ?? (dictionary["facility"] as? String)
                            ?? (dictionary["tenant"] as? String)
                    }()
                    if let facilityID, !facilityID.isEmpty, seen.insert("\(facilityID)|\(code)").inserted {
                        var visited = Set<String>()
                        let pair = coordinates(in: facility, visited: &visited)
                            ?? coordinates(in: tenant, visited: &visited)
                            ?? coordinates(in: dictionary, visited: &visited)
                        result.append(AccountAccess(
                            facilityID: facilityID,
                            gateCode: code,
                            latitude: pair?.0,
                            longitude: pair?.1
                        ))
                    }
                }
                dictionary.values.forEach(visit)
            } else if let array = value as? [Any] {
                array.forEach(visit)
            }
        }

        visit(raw)
        return result
    }

    static func devices(from raw: Any) -> [AccessDevice] {
        var result: [AccessDevice] = []
        var seen = Set<String>()

        func visit(_ value: Any) {
            if let dictionary = value as? [String: Any] {
                let objectID = firstString(dictionary, keys: ["ObjectId", "objectId", "deviceID", "deviceId"])
                let description = firstString(dictionary, keys: ["DeviceDescription", "deviceDescription", "description"])
                if let objectID, !objectID.isEmpty, let description, !description.isEmpty, seen.insert(objectID).inserted {
                    result.append(AccessDevice(id: objectID, description: description))
                }
                dictionary.values.forEach(visit)
            } else if let array = value as? [Any] {
                array.forEach(visit)
            }
        }

        visit(raw)
        return result
    }

    private static func firstString(_ dictionary: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = dictionary[key] as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { return trimmed }
            } else if let value = dictionary[key] as? NSNumber {
                return value.stringValue
            }
        }
        return nil
    }

    private static func firstDouble(_ dictionary: [String: Any], keys: [String]) -> Double? {
        for key in keys {
            if let value = dictionary[key] as? NSNumber { return value.doubleValue }
            if let value = dictionary[key] as? String, let parsed = Double(value) { return parsed }
        }
        return nil
    }
}

final class LocationGate: NSObject, ObservableObject, CLLocationManagerDelegate {
    enum Preparation {
        case ready
        case waitingForAuthorization
        case waitingForLocation
        case denied
        case unavailable
    }

    @Published private(set) var latestLocation: CLLocation?
    private let manager = CLLocationManager()
    private var shouldRequestAlwaysAfterWhenInUse = false
    var onLocationUpdate: (() -> Void)?
    var onAuthorizationChange: ((CLAuthorizationStatus) -> Void)?
    var onLocationFailure: ((Error) -> Void)?

    override init() {
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyBest
        manager.allowsBackgroundLocationUpdates = true
    }

    var authorizationStatus: CLAuthorizationStatus { manager.authorizationStatus }

    func requestHandsFreeAuthorization() {
        switch authorizationStatus {
        case .authorizedAlways:
            startBackgroundLocationMonitoring()
            return
        case .authorizedWhenInUse:
            manager.requestAlwaysAuthorization()
        case .notDetermined:
            shouldRequestAlwaysAfterWhenInUse = true
            manager.requestWhenInUseAuthorization()
        case .denied, .restricted:
            return
        @unknown default:
            return
        }
    }

    func startBackgroundLocationMonitoring() {
        guard authorizationStatus == .authorizedAlways else { return }
        manager.startMonitoringSignificantLocationChanges()
        manager.requestLocation()
    }

    func stopBackgroundLocationMonitoring() {
        manager.stopMonitoringSignificantLocationChanges()
    }

    func prepareCurrentLocation() -> Preparation {
        guard CLLocationManager.locationServicesEnabled() else { return .unavailable }

        switch authorizationStatus {
        case .authorizedAlways, .authorizedWhenInUse:
            if freshLocation != nil { return .ready }
            manager.requestLocation()
            return .waitingForLocation
        case .notDetermined:
            // Never call requestLocation while the permission prompt is pending.
            // Core Location raises an Objective-C exception in that state.
            manager.requestWhenInUseAuthorization()
            return .waitingForAuthorization
        case .denied, .restricted:
            return .denied
        @unknown default:
            return .unavailable
        }
    }

    func isWithinTenMiles(latitude: Double, longitude: Double) -> Bool? {
        guard authorizationStatus == .authorizedAlways || authorizationStatus == .authorizedWhenInUse else { return nil }
        guard (-90...90).contains(latitude), (-180...180).contains(longitude) else { return nil }
        guard let location = freshLocation else { return nil }
        let facility = CLLocation(latitude: latitude, longitude: longitude)
        return location.distance(from: facility) <= 10 * 1_609.344
    }

    private var freshLocation: CLLocation? {
        guard let latestLocation,
              abs(Date().timeIntervalSince(latestLocation.timestamp)) <= 15 * 60 else { return nil }
        return latestLocation
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let location = locations.last else { return }
        latestLocation = location
        KeychainStore.saveLastLocation(location)
        onLocationUpdate?()
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let status = manager.authorizationStatus
        if status == .authorizedWhenInUse, shouldRequestAlwaysAfterWhenInUse {
            shouldRequestAlwaysAfterWhenInUse = false
            manager.requestAlwaysAuthorization()
        } else if status == .authorizedAlways {
            shouldRequestAlwaysAfterWhenInUse = false
            startBackgroundLocationMonitoring()
        }
        onAuthorizationChange?(status)
        if status == .authorizedWhenInUse {
            manager.requestLocation()
        }
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        onLocationFailure?(error)
    }
}

enum CurrentLocationError: LocalizedError {
    case permissionRequired
    case backgroundAuthorizationRequired
    case timedOut
    case unavailable

    var errorDescription: String? {
        switch self {
        case .permissionRequired:
            return "Location permission is required."
        case .backgroundAuthorizationRequired:
            return "Always location access is required for a locked-phone gate request."
        case .timedOut:
            return "Parking could not get a current location quickly enough. Open Parking once near the gate, then try Siri again."
        case .unavailable:
            return "A current phone location was not available."
        }
    }
}

@MainActor
final class CurrentLocationProvider: NSObject, @preconcurrency CLLocationManagerDelegate {
    private static let cachedLocationMaxAge: TimeInterval = 5 * 60
    private let manager = CLLocationManager()
    private let stateLock = NSLock()
    private var continuation: CheckedContinuation<CLLocation, Error>?
    private var timeoutWorkItem: DispatchWorkItem?

    override init() {
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyBest
        manager.allowsBackgroundLocationUpdates = true
    }

    func requestLocation() async throws -> CLLocation {
        switch manager.authorizationStatus {
        case .authorizedAlways:
            break
        case .authorizedWhenInUse:
            throw CurrentLocationError.backgroundAuthorizationRequired
        default:
            throw CurrentLocationError.permissionRequired
        }

        if let systemLocation = manager.location,
           Self.isUsable(systemLocation, maxAge: Self.cachedLocationMaxAge) {
            KeychainStore.saveLastLocation(systemLocation)
            return systemLocation
        }
        if let savedLocation = KeychainStore.loadLastLocation(maxAge: Self.cachedLocationMaxAge) {
            return savedLocation
        }

        return try await withCheckedThrowingContinuation { continuation in
            stateLock.lock()
            if self.continuation != nil {
                stateLock.unlock()
                continuation.resume(throwing: CurrentLocationError.unavailable)
                return
            }
            self.continuation = continuation
            let timeout = DispatchWorkItem { [weak self] in
                Task { @MainActor [weak self] in
                    self?.finish(.failure(CurrentLocationError.timedOut))
                }
            }
            timeoutWorkItem = timeout
            stateLock.unlock()
            manager.requestLocation()
            DispatchQueue.global(qos: .userInitiated).asyncAfter(
                deadline: .now() + 4,
                execute: timeout
            )
        }
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let location = locations.last else {
            finish(.failure(CurrentLocationError.unavailable))
            return
        }
        KeychainStore.saveLastLocation(location)
        finish(.success(location))
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        finish(.failure(error))
    }

    private func finish(_ result: Result<CLLocation, Error>) {
        stateLock.lock()
        let continuation = self.continuation
        self.continuation = nil
        let timeout = timeoutWorkItem
        timeoutWorkItem = nil
        stateLock.unlock()
        timeout?.cancel()
        continuation?.resume(with: result)
    }

    private static func isUsable(_ location: CLLocation, maxAge: TimeInterval) -> Bool {
        let age = Date().timeIntervalSince(location.timestamp)
        return age >= -60 && age <= maxAge
    }
}

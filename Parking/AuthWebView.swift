import AuthenticationServices
import SwiftUI
import UIKit
import WebKit

enum CubeSmartSystemAuthError: LocalizedError {
    case couldNotStart
    case canceled

    var errorDescription: String? {
        switch self {
        case .couldNotStart:
            return "The secure CubeSmart browser sign-in could not be started."
        case .canceled:
            return "CubeSmart browser sign-in was canceled."
        }
    }
}

/// Uses Apple's system authentication session so iOS can offer its configured
/// password providers. The companion never reads, stores, or submits the
/// credential; the provider page and any MFA remain user-controlled.
final class CubeSmartSystemAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = CubeSmartSystemAuthSession()

    private var session: ASWebAuthenticationSession?

    func start(
        url: URL,
        callbackURLScheme: String,
        completion: @escaping (Result<URL, Error>) -> Void
    ) {
        session?.cancel()

        let authenticationSession = ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: callbackURLScheme
        ) { [weak self] callbackURL, error in
            self?.session = nil
            if let callbackURL {
                completion(.success(callbackURL))
            } else if let error {
                completion(.failure(error))
            } else {
                completion(.failure(CubeSmartSystemAuthError.canceled))
            }
        }
        authenticationSession.presentationContextProvider = self
        authenticationSession.prefersEphemeralWebBrowserSession = false
        session = authenticationSession

        guard authenticationSession.start() else {
            session = nil
            completion(.failure(CubeSmartSystemAuthError.couldNotStart))
            return
        }
    }

    func cancel() {
        session?.cancel()
        session = nil
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let windows = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
        return windows.first(where: { $0.isKeyWindow }) ?? UIWindow(frame: .zero)
    }
}

/// Presents CubeSmart's visible third-party sign-in page in a persistent
/// in-app WebKit session. The app never reads, stores, logs, or submits a
/// password and never handles MFA secrets.
struct CubeSmartAuthWebView: UIViewRepresentable {
    let authorizeURL: URL
    let onCallback: (URL) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCallback: onCallback, authorizeURL: authorizeURL)
    }

    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        // Persist only CubeSmart's web SSO cookies. OAuth tokens remain in the
        // device-only Keychain; passwords are never captured by this web view.
        configuration.websiteDataStore = .default()
        configuration.defaultWebpagePreferences.allowsContentJavaScript = true
        configuration.userContentController.addUserScript(
            WKUserScript(
                source: """
                (() => {
                    const markLoginFields = () => {
                        const username = document.querySelector(
                            "input[autocomplete='username'], input[type='email'], #email, #signInName"
                        );
                        const password = document.querySelector(
                            "input[autocomplete='current-password'], input[type='password'], #password"
                        );
                        if (username) username.setAttribute("autocomplete", "username");
                        if (password) password.setAttribute("autocomplete", "current-password");
                        const form = username?.form ?? password?.form;
                        if (form) form.setAttribute("autocomplete", "on");
                    };
                    markLoginFields();
                    new MutationObserver(markLoginFields).observe(document.documentElement, {
                        childList: true,
                        subtree: true
                    });
                })();
                """,
                injectionTime: .atDocumentEnd,
                forMainFrameOnly: true
            )
        )

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.load(URLRequest(url: authorizeURL))
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        guard context.coordinator.authorizeURL != authorizeURL else { return }
        context.coordinator.updateAuthorizeURL(authorizeURL)
        webView.load(URLRequest(url: authorizeURL))
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        private let onCallback: (URL) -> Void
        private var didHandleCallback = false
        private(set) var authorizeURL: URL

        init(onCallback: @escaping (URL) -> Void, authorizeURL: URL) {
            self.onCallback = onCallback
            self.authorizeURL = authorizeURL
        }

        func updateAuthorizeURL(_ authorizeURL: URL) {
            self.authorizeURL = authorizeURL
            didHandleCallback = false
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            if let url = navigationAction.request.url, isAuthCallback(url) {
                handleCallbackIfNeeded(url)
                decisionHandler(.cancel)
                return
            }
            decisionHandler(.allow)
        }

        func webView(
            _ webView: WKWebView,
            didStartProvisionalNavigation navigation: WKNavigation!
        ) {
            guard let url = webView.url, isAuthCallback(url) else { return }
            handleCallbackIfNeeded(url)
            webView.stopLoading()
        }

        private func handleCallbackIfNeeded(_ url: URL) {
            guard !didHandleCallback else { return }
            didHandleCallback = true
            onCallback(url)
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
    }
}

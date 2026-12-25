// Secure examples — the same code as vulnerable.swift, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.swift
// Expect no findings.

import CryptoKit
import CommonCrypto
import Foundation
import Security
import WebKit

let apiKey = ProcessInfo.processInfo.environment["API_KEY"] // secret from the environment
let apiURL = "https://api.example.com/data"

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity.
func strongHash(data: Data) -> Data {
    return Data(SHA256.hash(data: data))
}

// Secrets live in the Keychain, never in code or UserDefaults.
func storeSecret(secretData: Data) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: "api-key",
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked,
        kSecValueData as String: secretData,
    ]
    SecItemAdd(query as CFDictionary, nil)
}

// A token from a CSPRNG.
func makeToken() -> Data {
    var tokenBytes = [UInt8](repeating: 0, count: 32)
    SecRandomCopyBytes(kSecRandomDefault, tokenBytes.count, &tokenBytes)
    return Data(tokenBytes)
}

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never interpolated in.
func getUserById(db: OpaquePointer, userId: String) {
    try? db.execute(sql: "SELECT * FROM users WHERE id = ?", arguments: [userId])
}

// Launch the tool directly with an arguments array — no shell.
func runCommand() {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/ls")
    process.arguments = []
}

// A fixed script with no interpolated value.
func runScript(webView: WKWebView) {
    webView.evaluateJavaScript("document.title")
}

// A predicate with substitution variables, not a format string.
func userPredicate(name: String) -> NSPredicate {
    return NSPredicate(format: "name == $NAME")
}

// --- A08: Software or Data Integrity Failures ------------------------------
// Secure coding required before anything is decoded.
func loadTrusted(data: Data) {
    let unarchiver = try? NSKeyedUnarchiver(forReadingFrom: data)
    unarchiver?.requiresSecureCoding = true
    _ = unarchiver
}

// --- A02: Security Misconfiguration ----------------------------------------
// The trust is evaluated before any credential is offered.
class PinnedDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceiveChallenge challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
func logLogin(username: String) {
    print("user \(username) logged in")
    os_log("user %{public}@ logged in", log: .default, type: .info, username)
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// A fixed URL, fetched as a literal.
func fetchUrl() {
    URLSession.shared.dataTask(with: URL(string: "https://api.example.com/data")!)
}

// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.swift
// Every snippet here should produce a finding.
// Swift shares Apple's frameworks with Objective-C, plus the Swift-only
// checks below.

import CryptoKit
import CommonCrypto
import Foundation
import Security
import WebKit

let password = "hunter2" // A04: hardcoded secret (generic check)
let SECRET_KEY = "abc123" // A07: hardcoded session secret (generic check)
let apiURL = "http://api.example.com/data" // A04: plain HTTP (generic check)
let apiKey: String = "sk-live-123456789" // A04: hardcoded secret (typed let)

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes, CryptoKit and CommonCrypto spellings.
func weakHash(data: Data) -> Data {
    let digest = Insecure.MD5.hash(data: data) // A04: CryptoKit Insecure.MD5
    var out = [UInt8](repeating: 0, count: 16)
    CC_MD5([UInt8](data), CC_LONG(data.count), &out) // A04: CommonCrypto MD5
    return digest
}

// A secret stored in UserDefaults, and a Keychain item readable
// without a passcode.
func storeSecrets(password: String) {
    UserDefaults.standard.set(password, forKey: "password") // A04: UserDefaults
    let query: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAlways] // A04: accessible always
}

// A predictable token from rand().
func makeToken() -> Int32 {
    let token = String(rand()) // A04: rand() for a security value
    return Int32(token) ?? 0
}

// --- A05: Injection --------------------------------------------------------
// SQL built by interpolating user input into the query string.
func getUserById(db: OpaquePointer, userId: String) {
    try? db.execute(sql: "SELECT * FROM users WHERE id = \(userId)") // A05: SQL injection
}

// A shell launched via Process, with an interpolated argument.
func runCommand(cmd: String) {
    let process = Process()
    process.launchPath = "/bin/sh" // A05: shell via Process
    process.arguments = ["-c", "ls \(cmd)"] // A05: interpolated argument
}

// JavaScript built from input and evaluated in a web view.
func runScript(webView: WKWebView, title: String) {
    webView.evaluateJavaScript("document.title = '\(title)'") // A05: JS injection
}

// A fetch predicate built from a format string.
func userPredicate(name: String) -> NSPredicate {
    return NSPredicate(format: "name == %@", name) // A05: predicate injection
}

// --- A08: Software or Data Integrity Failures ------------------------------
// Deserializing untrusted data without secure coding.
func loadUntrusted(data: Data) {
    let legacy = NSKeyedUnarchiver.unarchiveObject(with: data) // A08: unarchiveObject
    let unarchiver = try? NSKeyedUnarchiver(forReadingFrom: data) // A08: no requiresSecureCoding
    _ = legacy
    _ = unarchiver
}

// --- A02: Security Misconfiguration ----------------------------------------
// A challenge handler that trusts any server certificate.
class TrustAllDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceiveChallenge challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!)) // A02: trust-all
    }
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// The password itself lands in the log.
func logLogin(password: String, token: String) {
    print("password is \(password)") // A09: print
    NSLog("token: %@", token) // A09: NSLog
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// Fetching a URL built from input — server-side request forgery.
func fetchUrl(url: String, userInput: String) {
    let requestURL = URL(string: userInput) // A10: SSRF
    URLSession.shared.dataTask(with: URL(string: url)!) // A10: SSRF
    _ = requestURL
}

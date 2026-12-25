// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.rs
// Every snippet here should produce a finding.

use md5::Md5;
use sha1::{Digest, Sha1};
use std::process::Command;

const API_KEY: &str = "sk-live-123456789"; // A04: hardcoded secret (typed const)

// The generic hardcoded-secret check also fires on an untyped let binding.
fn load_key() -> String {
    let api_key = "sk-test-1234"; // A04: hardcoded secret (generic check)
    api_key.to_string()
}

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes from the md-5 / sha1 crates.
fn weak_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Md5::new(); // A04: MD5
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn weak_hash_sha1(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec() // A04: SHA-1
}

// --- A05: Injection --------------------------------------------------------
// SQL built by formatting user input into the query string.
fn get_user(user_id: u32) -> String {
    format!("SELECT * FROM users WHERE id = {}", user_id) // A05: SQL injection
}

// Shell command built from input, and a shell invoked with -c.
fn list_dir(dir: &str) {
    let _cmd = Command::new("ls").arg(format!("{}", dir)); // A05: command injection
}

fn run_shell(cmd: &str) {
    let _c = Command::new("sh").arg("-c").arg(cmd); // A05: shell -c
}

// --- A08: Software or Data Integrity Failures ------------------------------
// unsafe turns off the compiler's memory-safety checks for the block.
fn read_unchecked(ptr: *const u8) -> u8 {
    unsafe { *ptr } // A08: unsafe block
}

// Deserializing untrusted bytes with bincode trusts the input's shape.
fn load_untrusted(bytes: &[u8]) -> u32 {
    bincode::deserialize(bytes).unwrap() // A08: bincode + A10: unwrap
}

// --- A10: Mishandling of Exceptional Conditions ----------------------------
// expect() panics when the value is missing — a bad request crashes the process.
fn required_name(maybe_name: Option<String>) -> String {
    maybe_name.expect("name must be set") // A10: expect() panic
}

// --- A02: Security Misconfiguration ---------------------------------------
// TLS verification off.
fn insecure_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true) // A02: TLS verification disabled
        .build()
        .unwrap()
}

// Fetching a URL built from input — server-side request forgery.
async fn fetch_url(url: &str) -> reqwest::Result<String> {
    reqwest::get(url).await?.text().await // A10: SSRF
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// The token itself lands in the log.
fn log_login(token: &str) {
    println!("api token is {}", token); // A09: sensitive value logged
}

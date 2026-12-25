// Secure examples — the same code as vulnerable.rs, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.rs
// Expect no findings.

use sha2::{Digest, Sha256};
use std::env;
use std::process::Command;

fn load_key() -> Result<String, env::VarError> {
    env::var("API_KEY")
}

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity.
fn strong_hash(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never formatted in.
async fn get_user(pool: &sqlx::PgPool, user_id: i32) -> Result<String, sqlx::Error> {
    let row: (String,) = sqlx::query_as("SELECT name FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    Ok(row.0)
}

// Command arguments passed separately, no shell, no formatting.
fn list_dir(dir: &str) {
    let _cmd = Command::new("ls").arg(dir);
}

// --- A08: Software or Data Integrity Failures ------------------------------
// No unsafe blocks: safe Rust only.
fn read_checked(data: &[u8], index: usize) -> Option<u8> {
    data.get(index).copied()
}

// JSON for data you did not create.
fn load_untrusted(bytes: &[u8]) -> Result<u32, serde_json::Error> {
    serde_json::from_slice(bytes)
}

// --- A10: Mishandling of Exceptional Conditions ----------------------------
// Errors propagate with ? instead of panicking.
fn required_name(maybe_name: Option<String>) -> Result<String, &'static str> {
    maybe_name.ok_or("name must be set")
}

// --- A02: Security Misconfiguration ---------------------------------------
// Default client: certificates are verified.
fn secure_client() -> reqwest::Client {
    reqwest::Client::new()
}

// Fetch only a fixed, allow-listed URL.
async fn fetch_fixed() -> reqwest::Result<String> {
    reqwest::get("https://api.example.com/data").await?.text().await
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
fn log_login(username: &str) {
    println!("user {} logged in", username);
}

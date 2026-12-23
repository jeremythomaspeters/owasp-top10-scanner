// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.kt
// Every snippet here should produce a finding.

package com.example.vulnerable

import com.auth0.jwt.algorithms.Algorithm
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import java.io.InputStream
import java.io.ObjectInputStream
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.sql.Statement
import java.util.Random
import javax.crypto.Cipher
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import javax.servlet.http.Cookie
import javax.servlet.http.HttpServletResponse
import javax.xml.parsers.DocumentBuilderFactory
import org.slf4j.LoggerFactory

// A04: hardcoded secret + plain HTTP (generic checks)
private val apiKey = "sk-live-abc123xyz"
private val apiUrl = "http://api.example.com/data"

private val logger = LoggerFactory.getLogger("Vulnerable")

// --- A02: Security Misconfiguration ---------------------------------------
// Obsolete TLS version and a TrustManager that accepts every certificate.
fun weakTls(): SSLContext {
    return SSLContext.getInstance("TLSv1") // A02: TLS 1.0
}

val trustAll = object : X509TrustManager {
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) { // A02: empty checkServerTrusted
    }
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    }
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

// --- A03: Injection --------------------------------------------------------
// SQL built by interpolating values into the query string.
fun getUserByName(statement: Statement, name: String) {
    statement.executeQuery("SELECT * FROM users WHERE name = '$name'") // A03: SQL injection
}

fun getUserById(jdbcTemplate: JdbcTemplate, id: Int, rowMapper: org.springframework.jdbc.core.RowMapper<String>) {
    jdbcTemplate.query("SELECT * FROM users WHERE id = $id", rowMapper) // A03: SQL injection
}

// Shell command built from input.
fun listDir(dir: String) {
    Runtime.getRuntime().exec("ls $dir") // A03: command injection
}

// XML parsed with no XXE protection.
fun parseXml(input: InputStream) {
    val factory = DocumentBuilderFactory.newInstance() // A03: XXE
    factory.newDocumentBuilder().parse(input)
}

// --- A04: Cryptographic Failures -------------------------------------------
fun weakHash(password: String): ByteArray {
    val md = MessageDigest.getInstance("MD5") // A04: MD5
    return md.digest(password.toByteArray())
}

fun weakCipher(key: ByteArray, data: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding") // A04: ECB mode
    cipher.init(Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"))
    return cipher.doFinal(data)
}

// Predictable token from a seeded Random.
fun makeToken(): String {
    val token = String.valueOf(Random(42).nextInt(1000000)) // A04: seeded Random token
    return token
}

// JWT with no signature.
fun makeNoneToken(): String {
    return com.auth0.jwt.JWT.create().sign(Algorithm.none()) // A04: alg none
}

// Hardcoded secret in a map literal.
fun hardcodedHeaders(): Map<String, String> {
    return mapOf("token" to "abc12345") // A04: hardcoded secret
}

// --- A07: Authentication Failures ------------------------------------------
fun weakPasswordHash(password: String): String {
    return BCryptPasswordEncoder(4).encode(password) // A07: bcrypt cost 4
}

fun setSessionCookie(response: HttpServletResponse, token: String) {
    val cookie = Cookie("session", token) // A07: cookie flags missing
    response.addCookie(cookie)
}

// --- A08: Software or Data Integrity Failures ------------------------------
fun loadSession(input: InputStream): Any? {
    return ObjectInputStream(input).readObject() // A08: unsafe deserialization
}

// --- A09: Security Logging and Alerting Failures ---------------------------
fun logSecrets(token: String) {
    logger.info("User logged in with token {}", token) // A09: token in the log
}

// --- A10: Mishandling of Exceptional Conditions (SSRF) ---------------------
fun fetchUrl(userUrl: String): String {
    return URL(userUrl).readText() // A10: SSRF
}

fun main() {
}

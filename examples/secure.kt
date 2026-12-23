// Secure examples — every pattern here is the safe counterpart of a
// snippet in vulnerable.kt. Run the scanner against this file:
//   python scanner.py examples/secure.kt
// It must come back clean.

package com.example.secure

import com.fasterxml.jackson.databind.ObjectMapper
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.web.client.RestTemplate
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import javax.crypto.Cipher
import javax.net.ssl.SSLContext
import javax.servlet.http.Cookie
import javax.servlet.http.HttpServletResponse
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.slf4j.LoggerFactory
import kotlin.random.Random

private val logger = LoggerFactory.getLogger("Secure")

// Secrets come from the environment, never from source.
private val apiKey = System.getenv("API_KEY")
private val apiUrl = "https://api.example.com/data"

// --- A02: strong TLS --------------------------------------------------------
fun strongTls(): SSLContext {
    return SSLContext.getInstance("TLSv1.3")
}

// --- A03: parameterized queries, separate command args, XXE-safe XML -------
fun getUserByName(connection: Connection, name: String) {
    val statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?")
    statement.setString(1, name)
    statement.executeQuery()
}

fun listDir(dir: String) {
    ProcessBuilder("ls", dir)
}

fun parseXml(input: InputStream) {
    val factory = DocumentBuilderFactory.newInstance()
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.newDocumentBuilder().parse(input)
}

// --- A04: SHA-256, AES-GCM, SecureRandom ------------------------------------
fun strongHash(password: String): ByteArray {
    val md = MessageDigest.getInstance("SHA-256")
    return md.digest(password.toByteArray())
}

fun strongCipher(key: ByteArray, data: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"))
    return cipher.doFinal(data)
}

fun makeToken(): String {
    return String.valueOf(SecureRandom().nextInt(1000000))
}

// kotlin.random.Random is fine for non-security values (a dice roll).
fun rollDice(): Int {
    return Random.nextInt(6) + 1
}

// --- A07: default bcrypt cost, cookie flags set ----------------------------
fun strongPasswordHash(password: String): String {
    return BCryptPasswordEncoder().encode(password)
}

fun setSessionCookie(response: HttpServletResponse, token: String) {
    val cookie = Cookie("session", token)
    cookie.setHttpOnly(true)
    cookie.setSecure(true)
    response.addCookie(cookie)
}

// --- A08: JSON into a known type --------------------------------------------
fun loadJson(input: InputStream, mapper: ObjectMapper): Any? {
    return mapper.readValue(input, Any::class.java)
}

// --- A09: log the event, never the value ------------------------------------
fun logLogin(username: String) {
    logger.info("User {} logged in", username)
}

// --- A10: fetch a fixed, allow-listed URL -----------------------------------
fun fetchApi(): String {
    return URL("https://api.example.com/data").readText()
}

fun fetchApi2(restTemplate: RestTemplate): String? {
    return restTemplate.getForObject("https://api.example.com/data", String::class.java)
}

fun main() {
}

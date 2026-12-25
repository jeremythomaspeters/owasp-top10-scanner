// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.scala
// Every snippet here should produce a finding.
// Scala inherits the Java checks, plus the Scala-only checks below.

import java.security.MessageDigest
import javax.crypto.Cipher
import java.io.{FileInputStream, ObjectInputStream}
import java.sql.Connection
import scala.sys.process.Process
import scala.io.Source

val password = "hunter2" // A04: hardcoded secret (generic check)
val SECRET_KEY = "abc123" // A07: hardcoded session secret (generic check)
val url = "http://api.example.com/data" // A04: plain HTTP (generic check)
val apiKey: String = "sk-live-123456789" // A04: hardcoded secret (typed val)

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes and ciphers, JVM spellings.
def weakHash(data: Array[Byte]): Array[Byte] = {
  MessageDigest.getInstance("MD5").digest(data) // A04: MD5 (Java check)
}

def weakCipher(): Cipher = {
  Cipher.getInstance("DES/ECB/PKCS5Padding") // A04: DES/ECB (Java check)
}

// A predictable token from scala.util.Random.
def makeToken(): String = {
  val token = scala.util.Random.nextInt(1000000).toString // A04: scala.util.Random
  token
}

// --- A05: Injection --------------------------------------------------------
// SQL built by interpolating user input into the query string.
def getUserByName(conn: Connection, name: String) = {
  val stmt = conn.createStatement()
  stmt.executeQuery(s"SELECT * FROM users WHERE name = '$name'") // A05: SQL injection
}

// Shell commands built from input.
def listDir(dir: String) = {
  Process(s"ls $dir") // A05: command injection
  s"cat $dir"! // A05: command injection
}

// --- A08: Software or Data Integrity Failures ------------------------------
// Deserializing untrusted data with ObjectInputStream.
def loadUntrusted(stream: FileInputStream): AnyRef = {
  new ObjectInputStream(stream).readObject() // A08: ObjectInputStream (Java check)
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// The password itself lands in the log.
def logLogin(password: String): Unit = {
  logger.info(s"password is $password") // A09: sensitive value logged
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// Fetching a URL built from input — server-side request forgery.
def fetchUrl(ws: play.api.libs.ws.WSClient, url: String) = {
  ws.url(url) // A10: SSRF
}

def readUrl(userUrl: String): String = {
  Source.fromURL(userUrl).mkString // A10: SSRF
}

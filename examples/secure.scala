// Secure examples — the same code as vulnerable.scala, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.scala
// Expect no findings.

import java.security.{MessageDigest, SecureRandom}
import javax.crypto.Cipher
import java.sql.Connection
import scala.sys.process.Process
import scala.util.Using

val apiKey: String = sys.env("API_KEY") // secret from the environment
val url = "https://api.example.com/data"

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity, AES-GCM for encryption.
def strongHash(data: Array[Byte]): Array[Byte] = {
  MessageDigest.getInstance("SHA-256").digest(data)
}

def strongCipher(): Cipher = {
  Cipher.getInstance("AES/GCM/NoPadding")
}

// A token from the operating system's random source.
def makeToken(): Array[Byte] = {
  val token = new Array[Byte](32)
  new SecureRandom().nextBytes(token)
  token
}

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never interpolated in.
def getUserByName(conn: Connection, name: String) = {
  val stmt = conn.prepareStatement("SELECT * FROM users WHERE name = ?")
  stmt.setString(1, name)
  stmt.executeQuery()
}

// Arguments passed as a Seq — no shell, no interpolation.
def listDir(dir: String) = {
  Process(Seq("ls", dir))
}

// --- A08: Software or Data Integrity Failures ------------------------------
// JSON for data you did not create.
def loadUntrusted(data: String): Map[String, Any] = {
  import io.circe.parser._
  parse(data).getOrElse(throw new IllegalArgumentException("bad json")).asObject
    .map(_.toMap)
    .getOrElse(Map.empty)
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
def logLogin(username: String): Unit = {
  logger.info(s"user $username logged in")
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// Fetch only a fixed, allow-listed URL.
def fetchFixed(ws: play.api.libs.ws.WSClient) = {
  ws.url("https://api.example.com/data")
}

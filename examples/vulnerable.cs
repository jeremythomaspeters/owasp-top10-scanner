// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.cs
// Every snippet here should produce a finding.

using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Xml;

string password = "hunter2"; // A04: hardcoded secret (generic check)
const string SECRET_KEY = "abc123"; // A07: hardcoded session secret (generic check)
string apiUrl = "http://api.example.com/data"; // A04: plain HTTP (generic check)

// --- A05: Injection --------------------------------------------------------
// SQL built by interpolating / concatenating user input.
SqlCommand GetUserByName(SqlConnection conn, string name) {
    var cmd = new SqlCommand($"SELECT * FROM users WHERE name = '{name}'", conn); // A05: SQL injection
    return cmd;
}

SqlCommand GetUserById(SqlConnection conn, string id) {
    var cmd = new SqlCommand("SELECT * FROM users WHERE id = '" + id + "'", conn); // A05: SQL injection
    return cmd;
}

// A shell command built from input.
void RunCommand(string userInput) {
    Process.Start($"myapp {userInput}"); // A05: command injection
    Process.Start("myapp " + userInput); // A05: command injection
}

// Request data written straight to the response.
void ShowName() {
    Response.Write(Request["name"]); // A05: reflected XSS
}

// Request validation off — unencoded input reaches the page.
[ValidateInput(false)]
public class UnsafePage : System.Web.UI.Page { } // A05: ValidateInput false

// --- A08: Software or Data Integrity Failures ------------------------------
// BinaryFormatter deserializes untrusted data.
object LoadUntrusted(Stream stream) {
    var formatter = new BinaryFormatter(); // A08: BinaryFormatter
    return formatter.Deserialize(stream);
}

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes and ciphers.
byte[] WeakHash(byte[] data) {
    using var md5 = MD5.Create(); // A04: MD5
    return md5.ComputeHash(data);
}

void WeakCipher() {
    var des = new DESCryptoServiceProvider(); // A04: DES
}

// --- A05: Injection (XXE) --------------------------------------------------
// DTDs enabled and an external resolver on the XML reader.
void LoadXml(string path) {
    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // A05: XXE
    settings.XmlResolver = new XmlUrlResolver(); // A05: XXE
    using var reader = XmlReader.Create(path, settings);
}

// --- A02: Security Misconfiguration ----------------------------------------
// Any server certificate is accepted.
HttpClient InsecureClient() {
    var handler = new HttpClientHandler();
    handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // A02: TLS verification disabled
    return new HttpClient(handler);
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// The password itself lands in the log.
void LogLogin(string password) {
    Console.WriteLine($"password: {password}"); // A09: sensitive value logged
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// Fetching a URL built from input — server-side request forgery.
async Task<string> FetchUrl(HttpClient client, string url) {
    return await client.GetAsync(url).Result.Content.ReadAsStringAsync(); // A10: SSRF
}

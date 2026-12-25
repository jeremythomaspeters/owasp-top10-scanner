// Secure examples — the same code as vulnerable.cs, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.cs
// Expect no findings.

using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using System.Web;
using System.Xml;

string apiKey = Environment.GetEnvironmentVariable("API_KEY")!; // secret from the environment
string apiUrl = "https://api.example.com/data";

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never concatenated in.
SqlCommand GetUserByName(SqlConnection conn, string name) {
    var cmd = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
    cmd.Parameters.AddWithValue("@name", name);
    return cmd;
}

// The program and its arguments are passed separately — no shell.
void RunCommand(string userInput) {
    var info = new ProcessStartInfo("myapp");
    info.ArgumentList.Add(userInput);
    Process.Start(info);
}

// Output is encoded before it reaches the page.
void ShowName() {
    var encoded = HttpUtility.HtmlEncode(Request["name"]);
}

// Request validation stays on (the default).
public class SafePage : System.Web.UI.Page { }

// --- A08: Software or Data Integrity Failures ------------------------------
// System.Text.Json for data you did not create.
T? LoadUntrusted<T>(string data) {
    return JsonSerializer.Deserialize<T>(data);
}

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity, AES-GCM for encryption.
byte[] StrongHash(byte[] data) {
    using var sha256 = SHA256.Create();
    return sha256.ComputeHash(data);
}

Aes StrongCipher() {
    return Aes.Create();
}

// --- A05: Injection (XXE) --------------------------------------------------
// DTDs prohibited and no external resolver.
void LoadXml(string path) {
    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
    using var reader = XmlReader.Create(path, settings);
}

// --- A02: Security Misconfiguration ----------------------------------------
// Default handler: certificates are verified.
HttpClient SecureClient() {
    return new HttpClient();
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
void LogLogin(string username) {
    Console.WriteLine($"user {username} logged in");
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// Fetch only a fixed, allow-listed URL.
async Task<string> FetchFixed(HttpClient client) {
    return await client.GetStringAsync("https://api.example.com/data");
}

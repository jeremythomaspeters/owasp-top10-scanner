// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.go
// Every snippet here should produce a finding.

package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os/exec"
	"text/template"

	_ "net/http/pprof"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const SECRET_KEY = "super-secret-key-123" // A07: hardcoded session secret (generic check)
const API_URL = "http://api.example.com/data" // A04: plain HTTP (generic check)

// --- A02: Security Misconfiguration ---------------------------------------
// TLS verification off and an obsolete TLS version allowed.
func weakTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS11} // A02: InsecureSkipVerify + TLS 1.1
}

// A server with no timeouts, started with ListenAndServe.
func serveNoTimeouts(mux http.Handler) {
	server := &http.Server{Addr: ":8080", Handler: mux} // A02: no timeouts set
	_ = server
	http.ListenAndServe(":8080", nil) // A02: no timeouts at all
}

// CORS open to every origin.
func openCORS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*") // A02: wildcard CORS
}

// --- A03: Injection --------------------------------------------------------
// SQL built by formatting user input into the query string.
func getUser(db *sql.DB, userID int) {
	query := fmt.Sprintf("SELECT * FROM users WHERE id = %d", userID) // A03: SQL injection
	rows, _ := db.Query(query)
	_ = rows
}

func getUserByName(db *sql.DB, name string) {
	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'") // A03: SQL injection
	_ = rows
}

// Shell command built from input, and a shell invoked with -c.
func listDir(dir string) {
	cmd := exec.Command("ls " + dir) // A03: command injection
	_ = cmd
}

func runShell(cmd string) {
	c := exec.Command("sh", "-c", cmd) // A03: shell -c
	_ = c
}

// HTML rendered with text/template: no escaping.
func renderPage(w http.ResponseWriter, data any) {
	tmpl := template.Must(template.ParseFiles("page.html")) // A03: text/template for HTML
	_ = tmpl.Execute(w, data)
}

// --- A04: Cryptographic Failures -------------------------------------------
// Weak hashes (the imports above are the findings).
func weakHash(password string) []byte {
	h := md5.New() // A04: MD5
	h.Write([]byte(password))
	return h.Sum(nil)
}

func weakHash2(password string) []byte {
	h := sha1.New() // A04: SHA1
	h.Write([]byte(password))
	return h.Sum(nil)
}

func weakCipher(key []byte) {
	_, _ = des.NewCipher(key) // A04: DES
}

// Predictable token from math/rand.
func makeToken() string {
	token := fmt.Sprintf("%d", rand.Intn(1000000)) // A04: math/rand token
	return token
}

// JWT with no signature, and a JWT signed with a hardcoded key.
func makeUnsignedToken(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodNone, claims) // A04: alg none
	return token.SignedString(jwt.UnsafeAllowNoneSignatureType)
}

func makeSignedToken(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte("hardcoded-secret")) // A04: hardcoded signing key
}

// Hardcoded secrets: := declaration and map literal.
func hardcodedSecrets() {
	apiKey := "sk-live-abc123xyz" // A04: hardcoded secret
	creds := map[string]string{"token": "abc12345"} // A04: hardcoded secret
	_, _ = apiKey, creds
}

// --- A07: Authentication Failures ------------------------------------------
func weakPasswordHash(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost) // A07: MinCost
}

func weakPasswordHash2(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), 4) // A07: cost 4
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token}) // A07: flags missing
}

// --- A08: Software or Data Integrity Failures ------------------------------
func loadSession(r io.Reader) {
	dec := gob.NewDecoder(r) // A08: gob decode of untrusted input
	_ = dec
}

// --- A09: Security Logging and Alerting Failures ---------------------------
func logSecrets(token, password string) {
	log.Printf("user token: %s", token) // A09: token in the log
	log.Println(password) // A09: password in the log
}

// --- A10: Mishandling of Exceptional Conditions (SSRF) ---------------------
func fetchURL(userURL string) {
	resp, _ := http.Get(userURL) // A10: SSRF
	_ = resp
}

func fetchURL2(userURL string) {
	req, _ := http.NewRequest("GET", userURL, nil) // A10: SSRF
	_ = req
}

func fetchURL3(userURL string) {
	client := &http.Client{}
	resp, _ := client.Get(userURL) // A10: SSRF
	_ = resp
}

func main() {}

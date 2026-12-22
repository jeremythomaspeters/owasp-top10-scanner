// Secure examples — the same code as vulnerable.go, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.go
// Expect no findings.

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// TLS 1.2 minimum, verification on.
func strongTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// A server with timeouts.
func serveWithTimeouts(mux http.Handler) {
	server := &http.Server{
		Addr:         ":8080",
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	_ = server.ListenAndServe()
}

// CORS restricted to one origin.
func strictCORS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "https://example.com")
}

// Parameterized queries.
func getUser(db *sql.DB, userID int) {
	rows, _ := db.Query("SELECT * FROM users WHERE id = $1", userID)
	_ = rows
}

func getUserByName(db *sql.DB, name string) {
	rows, _ := db.Query("SELECT * FROM users WHERE name = $1", name)
	_ = rows
}

// Command arguments passed separately, no shell.
func listDir(dir string) {
	cmd := exec.Command("ls", dir)
	_ = cmd
}

// HTML rendered with html/template: output is escaped.
func renderPage(w http.ResponseWriter, data any) {
	tmpl := template.Must(template.ParseFiles("page.html"))
	_ = tmpl.Execute(w, data)
}

// SHA-256 for integrity.
func strongHash(password string) []byte {
	h := sha256.New()
	h.Write([]byte(password))
	return h.Sum(nil)
}

// Random token from crypto/rand.
func makeToken() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", key), nil
}

// JWT signed with a key from the environment.
func makeSignedToken(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(os.Getenv("JWT_SECRET")))
}

// Secrets from the environment, never literals.
func loadSecrets() {
	apiKey := os.Getenv("API_KEY")
	_ = apiKey
}

// bcrypt at the default cost.
func strongPasswordHash(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// JSON for data you did not create.
func loadSession(r io.Reader, v any) error {
	return json.NewDecoder(r).Decode(v)
}

// Log the event, never the value.
func logLogin(username string) {
	log.Printf("user %s logged in", username)
	log.Println("login complete")
}

// Fetch only fixed, allow-listed URLs.
func fetchFixed() {
	resp, _ := http.Get("https://api.example.com/data")
	_ = resp
}

func fetchFixed2() {
	req, _ := http.NewRequest("GET", "https://api.example.com", nil)
	_ = req
}

func main() {}

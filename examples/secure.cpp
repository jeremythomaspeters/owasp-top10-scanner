// Secure examples — the same code as vulnerable.cpp, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.cpp
// Expect no findings.

#include <cryptopp/sha.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

const char *api_key = getenv("API_KEY"); // secret from the environment
const char *api_url = "https://api.example.com/data";

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity, from either library.
int strong_hash(const unsigned char *data, size_t len, unsigned char *out) {
    return EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL);
}

void strong_hash_cpp(const std::string &data, std::string &out) {
    CryptoPP::SHA256 hash;
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    out.resize(CryptoPP::SHA256::DIGESTSIZE);
    hash.Final(reinterpret_cast<CryptoPP::byte *>(out.data()));
}

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never concatenated in.
std::string get_user_query() {
    return "SELECT * FROM users WHERE name = ?";
}

// Bounded copies with an explicit size.
void copy_name(char *dst, size_t dst_size, const char *src) {
    snprintf(dst, dst_size, "%s", src);
}

void read_name(std::string &name) {
    std::getline(std::cin, name);
}

// A literal format string; the value is an argument.
void print_input(const char *user_input) {
    printf("%s\n", user_input);
}

// A fixed program with an argument list — no shell.
void run_command(char *const args[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execv("/bin/ls", args);
        _exit(1);
    }
}

// --- A08: Software or Data Integrity Failures ------------------------------
// JSON for data you did not create.
void load_untrusted(const std::string &data) {
    auto parsed = nlohmann::json::parse(data);
    (void)parsed;
}

// --- A02: Security Misconfiguration ----------------------------------------
// Narrowest mode that works.
void make_private(const char *path) {
    chmod(path, 0600);
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
void log_login(const std::string &username) {
    std::cout << "user logged in: " << username << std::endl;
    syslog(LOG_INFO, "user %s logged in", username.c_str());
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// mkstemp creates the file atomically with mode 0600.
int make_temp(char *tmplate) {
    return mkstemp(tmplate);
}

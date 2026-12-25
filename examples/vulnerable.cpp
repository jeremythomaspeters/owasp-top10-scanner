// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.cpp
// Every snippet here should produce a finding.
// C++ inherits the C checks, plus the C++-only checks below.

#include <boost/archive/binary_iarchive.hpp>
#include <cryptopp/md5.h>
#include <openssl/md5.h>
#include <openssl/des.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <syslog.h>

#define API_KEY "sk-live-123456789" // A04: hardcoded secret (#define)

const char *password = "hunter2"; // A04: hardcoded secret (generic check)
const char *SECRET_KEY = "abc123"; // A07: hardcoded session secret (generic check)
const char *API_URL = "http://api.example.com/data"; // A04: plain HTTP (generic check)

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes and ciphers, C and C++ spellings.
void weak_hash(const unsigned char *data, size_t len, unsigned char *out) {
    MD5(data, len, out); // A04: MD5
    CryptoPP::MD5 md5; // A04: CryptoPP MD5
    (void)md5;
}

void weak_cipher(void) {
    DES_key_schedule key;
    DES_cblock in, out;
    DES_ecb_encrypt(&in, &out, &key, DES_ENCRYPT); // A04: DES
}

// A predictable value from rand().
int make_value(void) {
    int token = rand(); // A04: rand() for a security value
    return token;
}

// --- A05: Injection --------------------------------------------------------
// SQL built by concatenating user input into the query string.
std::string get_user_query(const std::string &name) {
    return "SELECT * FROM users WHERE name = '" + name + "'"; // A05: SQL injection
}

// Unbounded copies into a fixed buffer.
void copy_name(char *dst, const char *src) {
    strcpy(dst, src); // A05: strcpy
    strcat(dst, src); // A05: strcat
}

void format_name(char *buf, const char *name) {
    sprintf(buf, "%s", name); // A05: sprintf
}

void read_name(char *buf) {
    gets(buf); // A05: gets
}

// The format string itself comes from input.
void print_input(const char *user_input) {
    printf(user_input); // A05: format string
}

// scanf with no field width overflows the buffer.
void read_word(char *buf) {
    scanf("%s", buf); // A05: scanf %s
}

// A shell command built from input.
void run_command(const char *user_cmd) {
    system(user_cmd); // A05: system()
    FILE *pipe = popen(user_cmd, "r"); // A05: popen()
    (void)pipe;
}

// --- A08: Software or Data Integrity Failures ------------------------------
// Deserializing untrusted data with a Boost input archive.
void load_untrusted(std::istream &stream) {
    boost::archive::binary_iarchive ia(stream); // A08: Boost deserialization
    (void)ia;
}

// --- A02: Security Misconfiguration ----------------------------------------
// World-writable file.
void make_world_writable(const char *path) {
    chmod(path, 0777); // A02: chmod 0777
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// The password itself lands on stdout.
void log_login(const std::string &password) {
    std::cout << "password: " << password << std::endl; // A09: sensitive value logged
    syslog(LOG_INFO, "login with password %s", password.c_str()); // A09: syslog
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// A predictable temporary-file name an attacker can claim first.
char *make_temp(char *buf) {
    return tmpnam(buf); // A10: tmpnam
}

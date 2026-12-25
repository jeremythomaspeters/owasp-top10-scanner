/* Secure examples — the same code as vulnerable.c, written safely.
 * Run the scanner against this file:  python scanner.py examples/secure.c
 * Expect no findings.
 */
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#define MAX_BUFFER 1024

const char *api_key = getenv("API_KEY"); /* secret from the environment */
const char *api_url = "https://api.example.com/data";

/* --- A04: Cryptographic Failures --------------------------------------- */
/* SHA-256 for integrity, AES-256-GCM for encryption. */
int strong_hash(const unsigned char *data, size_t len, unsigned char *out) {
    return EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL);
}

/* A token from the operating system's random source. */
int make_token(unsigned char *token, size_t len) {
    return (int)getrandom(token, len, 0);
}

/* --- A05: Injection (buffer overflows, format strings, shell) ---------- */
/* Bounded copies with an explicit size. */
void copy_name(char *dst, size_t dst_size, const char *src) {
    snprintf(dst, dst_size, "%s", src);
}

void read_name(char *buf, size_t buf_size) {
    fgets(buf, (int)buf_size, stdin);
}

/* A literal format string; the value is an argument. */
void print_input(const char *user_input) {
    printf("%s\n", user_input);
}

/* scanf with a field width that fits the buffer. */
void read_word(char *buf) {
    scanf("%63s", buf);
}

/* A fixed program with an argument list — no shell. */
void run_command(char *const args[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execv("/bin/ls", args);
        _exit(1);
    }
}

/* --- A02: Security Misconfiguration ------------------------------------ */
/* Narrowest mode that works. */
void make_private(const char *path) {
    chmod(path, 0600);
}

/* --- A09: Security Logging and Alerting Failures ------------------------ */
/* Log the event, never the value. */
void log_login(const char *username) {
    syslog(LOG_INFO, "user %s logged in", username);
}

/* --- A10: Mishandling of Exceptional Conditions ------------------------ */
/* mkstemp creates the file atomically with mode 0600. */
int make_temp(char *template) {
    return mkstemp(template);
}

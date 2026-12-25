/* Vulnerable examples — DO NOT USE IN PRODUCTION
 * Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
 * Run the scanner against this file:  python scanner.py examples/vulnerable.c
 * Every snippet here should produce a finding.
 */
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/des.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#define API_KEY "sk-live-123456789" /* A04: hardcoded secret (#define) */

const char *password = "hunter2"; /* A04: hardcoded secret (generic check) */
const char *SECRET_KEY = "abc123"; /* A07: hardcoded session secret (generic check) */
const char *API_URL = "http://api.example.com/data"; /* A04: plain HTTP (generic check) */

/* --- A04: Cryptographic Failures --------------------------------------- */
/* Broken hashes and ciphers. */
void weak_hash(const unsigned char *data, size_t len, unsigned char *out) {
    MD5(data, len, out); /* A04: MD5 */
    SHA1(data, len, out); /* A04: SHA-1 */
}

void weak_cipher(void) {
    DES_key_schedule key;
    DES_cblock in, out;
    DES_ecb_encrypt(&in, &out, &key, DES_ENCRYPT); /* A04: DES */
}

/* A predictable value from rand(). */
int make_token(void) {
    int token = rand(); /* A04: rand() for a security value */
    return token;
}

/* --- A05: Injection (buffer overflows, format strings, shell) ---------- */
/* Unbounded copies into a fixed buffer. */
void copy_name(char *dst, const char *src) {
    strcpy(dst, src); /* A05: strcpy */
    strcat(dst, src); /* A05: strcat */
}

void format_name(char *buf, const char *name) {
    sprintf(buf, "%s", name); /* A05: sprintf */
}

void read_name(char *buf) {
    gets(buf); /* A05: gets */
}

/* The format string itself comes from input. */
void print_input(const char *user_input) {
    printf(user_input); /* A05: format string */
}

/* scanf with no field width overflows the buffer. */
void read_word(char *buf) {
    scanf("%s", buf); /* A05: scanf %s */
}

/* A shell command built from input. */
void run_command(const char *user_cmd) {
    system(user_cmd); /* A05: system() */
    FILE *pipe = popen(user_cmd, "r"); /* A05: popen() */
    (void)pipe;
}

/* --- A02: Security Misconfiguration ------------------------------------ */
/* World-writable file. */
void make_world_writable(const char *path) {
    chmod(path, 0777); /* A02: chmod 0777 */
}

/* --- A09: Security Logging and Alerting Failures ------------------------ */
/* The password itself lands in the log. */
void log_login(const char *password) {
    syslog(LOG_INFO, "login with password %s", password); /* A09: sensitive value logged */
}

/* --- A10: Mishandling of Exceptional Conditions ------------------------ */
/* A predictable temporary-file name an attacker can claim first. */
char *make_temp(char *buf) {
    return tmpnam(buf); /* A10: tmpnam */
}

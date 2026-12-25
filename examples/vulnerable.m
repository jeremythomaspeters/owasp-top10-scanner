// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.m
// Every snippet here should produce a finding.
// Objective-C inherits the C checks, plus the Objective-C-only checks below.

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <openssl/md5.h>
#import <openssl/des.h>
#import <stdio.h>
#import <sys/stat.h>
#import <syslog.h>

#define API_KEY "sk-live-123456789" // A04: hardcoded secret (#define)

const char *password = "hunter2"; // A04: hardcoded secret (generic check)
const char *SECRET_KEY = "abc123"; // A07: hardcoded session secret (generic check)
const char *API_URL = "http://api.example.com/data"; // A04: plain HTTP (generic check)

// --- A04: Cryptographic Failures -------------------------------------------
// Broken hashes, C and Cocoa spellings.
void weakHash(const unsigned char *data, size_t len, unsigned char *out) {
    MD5(data, len, out); // A04: MD5
    CC_MD5(data, (CC_LONG)len, out); // A04: CommonCrypto MD5
}

void weakCipher(void) {
    DES_key_schedule key;
    DES_cblock in, out;
    DES_ecb_encrypt(&in, &out, &key, DES_ENCRYPT); // A04: DES
}

// A predictable value from rand().
int makeValue(void) {
    int token = rand(); // A04: rand() for a security value
    return token;
}

// A secret in a plain NSString literal — and one stored in NSUserDefaults.
void storeSecrets(NSString *password) {
    NSString *apiKey = @"sk-live-123456789"; // A04: hardcoded secret (NSString)
    [[NSUserDefaults standardUserDefaults] setObject:password forKey:@"password"]; // A04: NSUserDefaults
    (void)apiKey;
}

// --- A05: Injection --------------------------------------------------------
// SQL built by formatting user input into the query string.
NSString *getUserQuery(NSString *userId) {
    return [NSString stringWithFormat:@"SELECT * FROM users WHERE id = %@", userId]; // A05: SQL injection
}

// Unbounded copies into a fixed buffer.
void copyName(char *dst, const char *src) {
    strcpy(dst, src); // A05: strcpy
    strcat(dst, src); // A05: strcat
}

void formatName(char *buf, const char *name) {
    sprintf(buf, "%s", name); // A05: sprintf
}

void readName(char *buf) {
    gets(buf); // A05: gets
}

// The format string itself comes from input.
void printInput(const char *user_input) {
    printf(user_input); // A05: format string
}

// scanf with no field width overflows the buffer.
void readWord(char *buf) {
    scanf("%s", buf); // A05: scanf %s
}

// A shell command built from input, and a shell launched via NSTask.
void runCommand(const char *user_cmd) {
    system(user_cmd); // A05: system()
    FILE *pipe = popen(user_cmd, "r"); // A05: popen()
    (void)pipe;
}

void runTask(void) {
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/bin/sh"]; // A05: shell via NSTask
    [task setArguments:@[@"-c", @"ls"]];
    (void)task;
}

// A fetch predicate built from a format string.
NSPredicate *userPredicate(NSString *name) {
    return [NSPredicate predicateWithFormat:@"name == %@", name]; // A05: predicate injection
}

// --- A02: Security Misconfiguration ----------------------------------------
// World-writable file.
void makeWorldWritable(const char *path) {
    chmod(path, 0777); // A02: chmod 0777
}

// A challenge handler that trusts any server certificate.
@interface TrustAllDelegate : NSObject <NSURLSessionDelegate>
@end

@implementation TrustAllDelegate
- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    NSURLCredential *credential = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust]; // A02: trust-all
    completionHandler(NSURLSessionAuthChallengeUseCredential, credential);
}
@end

// --- A09: Security Logging and Alerting Failures ---------------------------
// The password itself lands in the log.
void logLogin(NSString *password) {
    NSLog(@"password: %@", password); // A09: NSLog
    syslog(LOG_INFO, "login with password %s", [password UTF8String]); // A09: syslog
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// A predictable temporary-file name an attacker can claim first.
char *makeTemp(char *buf) {
    return tmpnam(buf); // A10: tmpnam
}

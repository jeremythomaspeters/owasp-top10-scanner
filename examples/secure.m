// Secure examples — the same code as vulnerable.m, written safely.
// Run the scanner against this file:  python scanner.py examples/secure.m
// Expect no findings.

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <openssl/evp.h>
#import <stdio.h>
#import <sys/stat.h>
#import <syslog.h>
#import <unistd.h>

const char *api_key = getenv("API_KEY"); // secret from the environment
const char *api_url = "https://api.example.com/data";

// --- A04: Cryptographic Failures -------------------------------------------
// SHA-256 for integrity.
void strongHash(const unsigned char *data, size_t len, unsigned char *out) {
    CC_SHA256(data, (CC_LONG)len, out);
    EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL);
}

// Secrets live in the Keychain, never in code or NSUserDefaults.
void storeSecret(NSData *secretData) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrAccount: @"api-key",
        (__bridge id)kSecValueData: secretData,
    };
    SecItemAdd((__bridge CFDictionaryRef)query, NULL);
}

// --- A05: Injection --------------------------------------------------------
// Parameterized query: the value is bound, never formatted in.
NSString *getUserQuery(void) {
    return @"SELECT * FROM users WHERE id = ?";
}

// Bounded copies with an explicit size.
void copyName(char *dst, size_t dst_size, const char *src) {
    snprintf(dst, dst_size, "%s", src);
}

void readName(char *buf, size_t buf_size) {
    fgets(buf, (int)buf_size, stdin);
}

// A literal format string; the value is an argument.
void printInput(const char *user_input) {
    printf("%s\n", user_input);
}

// scanf with a field width that fits the buffer.
void readWord(char *buf) {
    scanf("%63s", buf);
}

// Launch the tool directly with an arguments array — no shell.
void runTask(void) {
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/ls"];
    [task setArguments:@[]];
    (void)task;
}

// A fixed program with an argument list — no shell.
void runCommand(char *const args[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execv("/bin/ls", args);
        _exit(1);
    }
}

// A predicate with substitution variables, not a format string.
NSPredicate *userPredicate(NSString *name) {
    return [NSPredicate predicateWithFormat:@"name == $NAME"];
}

// --- A02: Security Misconfiguration ----------------------------------------
// Narrowest mode that works.
void makePrivate(const char *path) {
    chmod(path, 0600);
}

// --- A09: Security Logging and Alerting Failures ---------------------------
// Log the event, never the value.
void logLogin(NSString *username) {
    NSLog(@"user %@ logged in", username);
    syslog(LOG_INFO, "user %s logged in", [username UTF8String]);
}

// --- A10: Mishandling of Exceptional Conditions ---------------------------
// mkstemp creates the file atomically with mode 0600.
int makeTemp(char *tmplate) {
    return mkstemp(tmplate);
}

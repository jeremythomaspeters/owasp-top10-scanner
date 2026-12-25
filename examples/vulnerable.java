// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.java
// Every snippet here should produce a finding.

package com.example.vulnerable;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.client.RestTemplate;

import javax.crypto.Cipher;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import java.beans.XMLDecoder;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import java.util.logging.Logger;

import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.Jwts;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

public class Vulnerable {

    private static final Logger log = Logger.getLogger(Vulnerable.class.getName());

    // A04: hardcoded secret + plain HTTP (generic checks)
    private static final String API_KEY = "sk-live-abc123xyz";
    private static final String API_URL = "http://api.example.com/data";

    // --- A02: Security Misconfiguration ---------------------------------------
    // Obsolete TLS version, hostname verification off, and a TrustManager
    // that accepts every certificate.
    public SSLContext weakTls() throws Exception {
        return SSLContext.getInstance("TLSv1"); // A02: TLS 1.0
    }

    public void noHostnameCheck() {
        HttpsURLConnection.setDefaultHostnameVerifier(new NoopHostnameVerifier()); // A02: hostname verification off
    }

    public TrustManager[] trustAll() {
        return new TrustManager[]{
            new X509TrustManager() {
                public void checkServerTrusted(X509Certificate[] chain, String authType) { // A02: empty checkServerTrusted
                }
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }
        };
    }

    // --- A05: Injection --------------------------------------------------------
    // SQL built by formatting user input into the query string.
    public void getUserByName(Statement statement, String name) throws Exception {
        String sql = String.format("SELECT * FROM users WHERE name = '%s'", name); // A05: SQL injection
        statement.executeQuery(sql);
    }

    public void getUserByEmail(Statement statement, String email) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE email = '" + email + "'"); // A05: SQL injection
    }

    public void findUsers(javax.persistence.EntityManager em, String name) {
        em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'", Object.class); // A05: SQL injection
    }

    // Shell command built from input.
    public void listDir(String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + dir); // A05: command injection
    }

    public void listDir2(String dir) throws Exception {
        new ProcessBuilder("ls " + dir); // A05: command injection
    }

    // XML parsed with no XXE protection.
    public void parseXml(InputStream input) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); // A05: XXE
        factory.newDocumentBuilder().parse(input);
    }

    // --- A04: Cryptographic Failures -------------------------------------------
    public byte[] weakHash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // A04: MD5
        return md.digest(password.getBytes());
    }

    public byte[] weakHash2(byte[] data) {
        return DigestUtils.getMd5Digest().digest(data); // A04: MD5
    }

    public byte[] weakCipher(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding"); // A04: DES/ECB
        cipher.init(Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "DES"));
        return cipher.doFinal(data);
    }

    // Predictable token and one-time code from java.util.Random / Math.random.
    public String makeToken() {
        String token = String.valueOf(new Random().nextInt(1000000)); // A04: Random token
        return token;
    }

    public String makeOtp() {
        String otp = String.valueOf((int) (Math.random() * 1000000)); // A04: Math.random OTP
        return otp;
    }

    // JWT with no signature, and a JWT signed with a hardcoded key.
    public String makeUnsignedToken() {
        return Jwts.builder().setSubject("user").compact(); // (the alg-none case is makeNoneToken below)
    }

    public String makeNoneToken() {
        return com.auth0.jwt.JWT.create().sign(com.auth0.jwt.algorithms.Algorithm.none()); // A04: alg none
    }

    public String makeSignedToken() {
        return Jwts.builder().setSubject("user")
                .signWith(SignatureAlgorithm.HS256, "hardcoded-signing-key") // A04: hardcoded signing key
                .compact();
    }

    // Hardcoded secret in a map literal.
    public Map<String, String> hardcodedHeaders() {
        Map<String, String> headers = new HashMap<>();
        headers.put("token", "abc12345"); // A04: hardcoded secret
        return headers;
    }

    // --- A07: Authentication Failures ------------------------------------------
    public String weakPasswordHash(String password) {
        return new BCryptPasswordEncoder(4).encode(password); // A07: bcrypt cost 4
    }

    public void setSessionCookie(HttpServletResponse response, String token) {
        Cookie sessionCookie = new Cookie("session", token); // A07: cookie flags missing
        response.addCookie(sessionCookie);
    }

    // --- A08: Software or Data Integrity Failures ------------------------------
    public Object loadSession(InputStream input) throws Exception {
        ObjectInputStream in = new ObjectInputStream(input); // A08: unsafe deserialization
        return in.readObject();
    }

    public Object loadXml(InputStream input) {
        XMLDecoder decoder = new XMLDecoder(input); // A08: unsafe deserialization
        return decoder.readObject();
    }

    public void configureMapper(ObjectMapper mapper) {
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL); // A08: Jackson default typing
    }

    public Object loadYaml(InputStream input) {
        return new org.yaml.snakeyaml.Yaml().load(input); // A08: SnakeYAML load
    }

    // --- A09: Security Logging and Alerting Failures ---------------------------
    public void logSecrets(String token, String password) {
        log.info("User logged in with token {}", token); // A09: token in the log
        System.out.println("password: " + password); // A09: password in the log
    }

    // --- A10: Mishandling of Exceptional Conditions (SSRF) ---------------------
    public void fetchUrl(String userUrl) throws Exception {
        new URL(userUrl).openConnection(); // A10: SSRF
    }

    public void fetchUrl2(String userUrl, RestTemplate restTemplate) {
        restTemplate.getForObject(userUrl, String.class); // A10: SSRF
    }

    public static void main(String[] args) {
    }
}

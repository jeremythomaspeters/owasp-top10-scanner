// Secure examples — every pattern here is the safe counterpart of a
// snippet in vulnerable.java. Run the scanner against this file:
//   python scanner.py examples/secure.java
// It must come back clean.

package com.example.secure;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.client.RestTemplate;

import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.net.URL;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.Random;
import java.util.logging.Logger;

public class Secure {

    private static final Logger log = Logger.getLogger(Secure.class.getName());

    // Secrets come from the environment, never from source.
    private static final String API_KEY = System.getenv("API_KEY");
    private static final String API_URL = "https://api.example.com/data";

    // --- A02: strong TLS, default hostname verification, real trust store ---
    public SSLContext strongTls() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    public TrustManagerFactory realTrustStore(KeyStore keyStore) throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(keyStore);
        return factory;
    }

    // --- A03: parameterized queries, separate command args, XXE-safe XML ---
    public void getUserByName(Connection connection, String name) throws Exception {
        PreparedStatement statement = connection.prepareStatement(
                "SELECT * FROM users WHERE name = ?");
        statement.setString(1, name);
        statement.executeQuery();
    }

    public void listDir(String dir) throws Exception {
        new ProcessBuilder("ls", dir);
    }

    public void parseXml(InputStream input) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.newDocumentBuilder().parse(input);
    }

    // --- A04: SHA-256, AES-GCM, SecureRandom, env-loaded signing key --------
    public byte[] strongHash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(password.getBytes());
    }

    public byte[] strongCipher(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"));
        return cipher.doFinal(data);
    }

    public String makeToken() {
        SecureRandom random = new SecureRandom();
        return String.valueOf(random.nextInt(1000000));
    }

    // java.util.Random is fine for non-security values (a dice roll).
    public int rollDice() {
        return new Random().nextInt(6) + 1;
    }

    // --- A07: default bcrypt cost, cookie flags set --------------------------
    public String strongPasswordHash(String password) {
        return new BCryptPasswordEncoder().encode(password);
    }

    public void setSessionCookie(HttpServletResponse response, String token) {
        Cookie sessionCookie = new Cookie("session", token);
        sessionCookie.setHttpOnly(true);
        sessionCookie.setSecure(true);
        response.addCookie(sessionCookie);
    }

    // --- A08: JSON into a known type, never Java deserialization -------------
    public Object loadJson(InputStream input, ObjectMapper mapper) throws Exception {
        return mapper.readValue(input, Object.class);
    }

    // --- A09: log the event, never the value ---------------------------------
    public void logLogin(String username) {
        log.info("User {} logged in", username);
    }

    // --- A10: fetch a fixed, allow-listed URL --------------------------------
    public void fetchApi() throws Exception {
        new URL("https://api.example.com/data").openConnection();
    }

    public void fetchApi2(RestTemplate restTemplate) {
        restTemplate.getForObject("https://api.example.com/data", String.class);
    }

    public static void main(String[] args) {
    }
}

package com.example.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthServiceTest {
    private FakeDatabase db;
    private PasswordHasher hasher;
    private AuthService auth;

    @BeforeEach
    void setUp() {
        db = new FakeDatabase();
        // Cheap Argon2 parameters keep the tests fast; production uses the strong defaults.
        hasher = new PasswordHasher(1024, 1, 1);
        auth = new AuthService(db, hasher);
    }

    // --- original behaviour -----------------------------------------------------------

    @Test
    void signsUpANewUser() {
        User user = auth.signup("ana@example.com", "correct horse battery staple");
        assertEquals(new User(1, "ana@example.com"), user);
    }

    @Test
    void doesNotStoreThePlainTextPassword() {
        auth.signup("ana@example.com", "correct horse battery staple");
        assertFalse(String.valueOf(db.users.get(0).get("password_hash")).contains("correct horse"));
    }

    @Test
    void rejectsAnInvalidEmail() {
        assertThrows(AuthException.class, () -> auth.signup("not-an-email", "secret123"));
    }

    @Test
    void rejectsADuplicateSignup() {
        auth.signup("ana@example.com", "secret123");
        assertThrows(AuthException.class, () -> auth.signup("ana@example.com", "another-secret"));
    }

    @Test
    void logsInWithTheRightPassword() {
        auth.signup("ana@example.com", "secret123");
        User user = auth.login("ana@example.com", "secret123");
        assertEquals("ana@example.com", user.email());
    }

    @Test
    void rejectsAWrongPassword() {
        auth.signup("ana@example.com", "secret123");
        assertThrows(AuthException.class, () -> auth.login("ana@example.com", "wrong-password"));
    }

    @Test
    void rejectsAnUnknownUser() {
        assertThrows(AuthException.class, () -> auth.login("nobody@example.com", "secret123"));
    }

    // --- password hashing (C2) --------------------------------------------------------

    @Test
    void storesPasswordsInArgon2idFormat() {
        auth.signup("ana@example.com", "correct horse battery staple");
        String stored = String.valueOf(db.users.get(0).get("password_hash"));
        assertTrue(stored.startsWith("$argon2id$"), "expected Argon2id PHC string, got: " + stored);
    }

    @Test
    void saltMakesTwoHashesOfTheSamePasswordDiffer() {
        auth.signup("ana@example.com", "secret123");
        auth.signup("bob@example.com", "secret123");
        assertNotEquals(
                db.users.get(0).get("password_hash"),
                db.users.get(1).get("password_hash"));
    }

    // --- SQL injection (C1) -----------------------------------------------------------

    @Test
    void emailLookupIsParameterizedNotInlined() {
        auth.signup("ana@example.com", "secret123");
        boolean anyInlinedEmail = db.log.stream()
                .anyMatch(q -> q.sql().toLowerCase().contains("ana@example.com"));
        assertFalse(anyInlinedEmail, "email must be bound as a parameter, never inlined into SQL");
    }

    @Test
    void injectionInEmailDoesNotBypassLookup() {
        auth.signup("ana@example.com", "secret123");
        // Classic tautology payload: must be treated as a (non-matching) literal email.
        assertThrows(AuthException.class,
                () -> auth.login("' OR '1'='1", "secret123"));
    }

    // --- user enumeration (H1) --------------------------------------------------------

    @Test
    void loginErrorIsIdenticalForUnknownEmailAndWrongPassword() {
        auth.signup("ana@example.com", "secret123");
        AuthException wrongPassword =
                assertThrows(AuthException.class, () -> auth.login("ana@example.com", "nope-nope"));
        AuthException unknownEmail =
                assertThrows(AuthException.class, () -> auth.login("ghost@example.com", "secret123"));
        assertEquals(wrongPassword.getMessage(), unknownEmail.getMessage());
    }

    // --- email casing (H3) ------------------------------------------------------------

    @Test
    void loginIsCaseInsensitiveOnEmail() {
        auth.signup("Ana@Example.com", "secret123");
        User user = auth.login("ANA@EXAMPLE.COM", "secret123");
        assertEquals("ana@example.com", user.email());
    }

    @Test
    void duplicateSignupIsCaseInsensitive() {
        auth.signup("ana@example.com", "secret123");
        assertThrows(AuthException.class, () -> auth.signup("ANA@example.com", "another-secret"));
    }

    @Test
    void existingMixedCaseRowCanLogIn() {
        seedLegacyUser(10, "OLGA.IVANOVA@EXAMPLE.COM", "secret123");
        User user = auth.login("olga.ivanova@example.com", "secret123");
        assertEquals("OLGA.IVANOVA@EXAMPLE.COM", user.email());
    }

    // --- input hardening (M1/M2) ------------------------------------------------------

    @Test
    void nullEmailOrPasswordThrowsAuthExceptionNotNpe() {
        assertThrows(AuthException.class, () -> auth.signup(null, "secret123"));
        assertThrows(AuthException.class, () -> auth.signup("ana@example.com", null));
        assertThrows(AuthException.class, () -> auth.login(null, "secret123"));
        assertThrows(AuthException.class, () -> auth.login("ana@example.com", null));
    }

    @Test
    void rejectsAShortPassword() {
        assertThrows(AuthException.class, () -> auth.signup("ana@example.com", "short"));
    }

    @Test
    void rejectsAnOverlongPassword() {
        String huge = "a".repeat(AuthService.MAX_PASSWORD_LENGTH + 1);
        assertThrows(AuthException.class, () -> auth.signup("ana@example.com", huge));
    }

    // --- legacy SHA-256 rows still work, and upgrade on login -------------------------

    @Test
    void legacySha256UserCanLogIn() {
        seedLegacyUser(20, "legacy@example.com", "secret123");
        User user = auth.login("legacy@example.com", "secret123");
        assertEquals("legacy@example.com", user.email());
    }

    @Test
    void loginUpgradesALegacyHashToArgon2id() {
        seedLegacyUser(21, "legacy@example.com", "secret123");
        assertTrue(hasher.needsRehash(String.valueOf(db.users.get(0).get("password_hash"))));

        auth.login("legacy@example.com", "secret123");

        String upgraded = String.valueOf(db.users.get(0).get("password_hash"));
        assertTrue(upgraded.startsWith("$argon2id$"));
        // And the user can still log in with the same password after the upgrade.
        assertEquals("legacy@example.com", auth.login("legacy@example.com", "secret123").email());
    }

    // --- helpers ----------------------------------------------------------------------

    private void seedLegacyUser(long id, String email, String password) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("email", email);
        row.put("password_hash", sha256Hex(password));
        db.users.add(row);
    }

    private static String sha256Hex(String s) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : h) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}

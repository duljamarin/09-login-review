package com.example.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.junit.jupiter.api.Test;

class PasswordHasherTest {
    private final PasswordHasher hasher = new PasswordHasher(1024, 1, 1);

    @Test
    void hashVerifiesTheRightPassword() {
        String stored = hasher.hash("correct horse battery staple");
        assertTrue(hasher.matches("correct horse battery staple", stored));
        assertFalse(hasher.matches("wrong", stored));
    }

    @Test
    void hashIsArgon2idAndSalted() {
        String a = hasher.hash("secret123");
        String b = hasher.hash("secret123");
        assertTrue(a.startsWith("$argon2id$"));
        assertNotEquals(a, b, "a random salt must make identical passwords hash differently");
        assertTrue(hasher.matches("secret123", a));
        assertTrue(hasher.matches("secret123", b));
    }

    @Test
    void verifiesLegacyBareSha256Hash() {
        String legacy = sha256Hex("secret123");
        assertTrue(hasher.matches("secret123", legacy));
        assertFalse(hasher.matches("wrong", legacy));
    }

    @Test
    void migratedHashVerifiesTheOriginalPassword() {
        String legacy = sha256Hex("secret123");
        String migrated = hasher.migrateSha256Hash(legacy);
        assertTrue(migrated.startsWith("$argon2id$"));
        assertTrue(hasher.matches("secret123", migrated),
                "wrapping the stored SHA-256 must still verify the original password");
    }

    @Test
    void needsRehashIsTrueForLegacyAndFalseForArgon2() {
        assertTrue(hasher.needsRehash(sha256Hex("secret123")));
        assertTrue(hasher.needsRehash(null));
        assertFalse(hasher.needsRehash(hasher.hash("secret123")));
    }

    @Test
    void matchesIsNullSafeAndRejectsGarbage() {
        assertFalse(hasher.matches(null, hasher.hash("x12345678")));
        assertFalse(hasher.matches("x12345678", null));
        assertFalse(hasher.matches("x12345678", "not-a-real-hash"));
    }

    @Test
    void hashVerifiesAcrossHasherInstances() {
        // A hash produced by one instance must verify on another because the parameters
        // are encoded in the stored string.
        String stored = new PasswordHasher(2048, 2, 1).hash("secret123");
        assertTrue(new PasswordHasher(1024, 1, 1).matches("secret123", stored));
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

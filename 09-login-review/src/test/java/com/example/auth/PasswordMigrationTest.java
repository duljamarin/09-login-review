package com.example.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PasswordMigrationTest {
    private FakeDatabase db;
    private PasswordHasher hasher;

    @BeforeEach
    void setUp() {
        db = new FakeDatabase();
        hasher = new PasswordHasher(1024, 1, 1);
    }

    @Test
    void migratesEveryLegacyRowAndLeavesThemLoginable() {
        seedLegacyUser(1, "jon.silva@example.com", "secret123");
        seedLegacyUser(2, "Marta.Lopez@Example.com", "another-secret");

        int upgraded = PasswordMigration.migrateLegacyPasswords(db, hasher);

        assertEquals(2, upgraded);
        for (Map<String, Object> row : db.users) {
            assertTrue(String.valueOf(row.get("password_hash")).startsWith("$argon2id$"));
        }
        // Passwords still verify against the migrated hashes.
        AuthService auth = new AuthService(db, hasher);
        assertEquals("jon.silva@example.com",
                auth.login("jon.silva@example.com", "secret123").email());
        // Migration upgrades only the password_hash; the stored email case is untouched,
        // and the case-insensitive lookup still finds the row.
        assertEquals("Marta.Lopez@Example.com",
                auth.login("marta.lopez@example.com", "another-secret").email());
    }

    @Test
    void migrationIsIdempotentAndSkipsAlreadyUpgradedRows() {
        seedLegacyUser(1, "jon.silva@example.com", "secret123");
        PasswordMigration.migrateLegacyPasswords(db, hasher);

        int secondRun = PasswordMigration.migrateLegacyPasswords(db, hasher);

        assertEquals(0, secondRun, "already-Argon2id rows must be skipped on a re-run");
    }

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

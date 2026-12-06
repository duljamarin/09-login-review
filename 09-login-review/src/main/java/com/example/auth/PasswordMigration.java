package com.example.auth;

import java.util.List;
import java.util.Map;

/**
 * One-off migration that upgrades every legacy {@code sha256hex} password hash to the
 * Argon2id format, so no row is left on the weak unsalted scheme (immediate coverage).
 *
 * <p>Crucially this needs no plaintext passwords: {@link PasswordHasher#migrateSha256Hash}
 * wraps the <em>existing stored hash</em>. Rows already in Argon2id format are skipped, so
 * the migration is idempotent and safe to re-run.
 *
 * <p>Against the real ~40k-row table this should run as a one-off operational job
 * (ideally batched/paged and inside a transaction). This method expresses the same logic
 * through the {@link Database} interface and is what the tests exercise.
 */
public final class PasswordMigration {

    private PasswordMigration() {
    }

    /** @return the number of rows upgraded. */
    public static int migrateLegacyPasswords(Database db, PasswordHasher hasher) {
        List<Map<String, Object>> rows = db.query("SELECT id, email, password_hash FROM users");
        int upgraded = 0;
        for (Map<String, Object> row : rows) {
            String stored = String.valueOf(row.get("password_hash"));
            if (!hasher.needsRehash(stored)) {
                continue;
            }
            db.query("UPDATE users SET password_hash = ? WHERE lower(email) = ?",
                    hasher.migrateSha256Hash(stored),
                    String.valueOf(row.get("email")).toLowerCase());
            upgraded++;
        }
        return upgraded;
    }
}

package com.example.auth;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

public class AuthService {
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");

    // Password policy. Minimum protects users; maximum bounds the cost of hashing an
    // attacker-supplied value (an unbounded password is a denial-of-service vector
    // against a deliberately slow hash).
    static final int MIN_PASSWORD_LENGTH = 8;
    static final int MAX_PASSWORD_LENGTH = 4096;

    // Shown for both "no such email" and "wrong password" so login does not reveal which
    // emails are registered.
    private static final String LOGIN_FAILED = "Invalid email or password";

    private final Database db;
    private final PasswordHasher hasher;
    // A valid hash we verify against when the account does not exist, so login takes a
    // similar amount of time whether or not the email is registered (defeats timing-based
    // account enumeration).
    private final String dummyHash;

    public AuthService(Database db) {
        this(db, new PasswordHasher());
    }

    public AuthService(Database db, PasswordHasher hasher) {
        this.db = db;
        this.hasher = hasher;
        this.dummyHash = hasher.hash("timing-equalizer-not-a-real-password");
    }

    public User signup(String email, String password) {
        String normalizedEmail = validateAndNormalizeEmail(email);
        validatePassword(password);

        if (findByEmail(normalizedEmail).isPresent()) {
            throw new AuthException("An account with this email already exists");
        }

        List<Map<String, Object>> rows = db.query(
                "INSERT INTO users (email, password_hash) VALUES (?, ?) RETURNING id, email",
                normalizedEmail, hasher.hash(password));

        return toUser(rows.get(0));
    }

    public User login(String email, String password) {
        Optional<Map<String, Object>> found =
                (email == null) ? Optional.empty() : findByEmail(normalizeEmail(email));

        if (found.isEmpty()) {
            // Run a verification anyway so timing does not betray that the email is unknown.
            hasher.matches(password == null ? "" : password, dummyHash);
            throw new AuthException(LOGIN_FAILED);
        }

        Map<String, Object> user = found.get();
        String storedHash = String.valueOf(user.get("password_hash"));

        if (!hasher.matches(password == null ? "" : password, storedHash)) {
            throw new AuthException(LOGIN_FAILED);
        }

        // Transparently upgrade a legacy (bare SHA-256) or outdated hash now that we have
        // the plaintext and know it is correct. Best-effort: a failure here must not block
        // an otherwise valid login.
        if (hasher.needsRehash(storedHash)) {
            try {
                db.query("UPDATE users SET password_hash = ? WHERE lower(email) = ?",
                        hasher.hash(password), String.valueOf(user.get("email")).toLowerCase());
            } catch (RuntimeException ignored) {
                // Leave the old hash in place; the next login will try again.
            }
        }

        return toUser(user);
    }

    private Optional<Map<String, Object>> findByEmail(String email) {
        List<Map<String, Object>> rows = db.query(
                "SELECT id, email, password_hash FROM users WHERE lower(email) = ? LIMIT 1",
                email);
        return rows.stream().findFirst();
    }

    private static String validateAndNormalizeEmail(String email) {
        if (email == null) {
            throw new AuthException("Invalid email address");
        }
        String normalized = normalizeEmail(email);
        if (!EMAIL_PATTERN.matcher(normalized).matches()) {
            throw new AuthException("Invalid email address");
        }
        return normalized;
    }

    private static String normalizeEmail(String email) {
        return email.trim().toLowerCase();
    }

    private static void validatePassword(String password) {
        if (password == null || password.isEmpty()) {
            throw new AuthException("Password is required");
        }
        if (password.length() < MIN_PASSWORD_LENGTH) {
            throw new AuthException("Password must be at least " + MIN_PASSWORD_LENGTH + " characters");
        }
        if (password.length() > MAX_PASSWORD_LENGTH) {
            throw new AuthException("Password must be at most " + MAX_PASSWORD_LENGTH + " characters");
        }
    }

    private static User toUser(Map<String, Object> row) {
        return new User(((Number) row.get("id")).longValue(), String.valueOf(row.get("email")));
    }
}

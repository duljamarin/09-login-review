package com.example.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Password hashing for the auth module.
 *
 * <p>The stored format is Argon2id applied over the SHA-256 (hex) of the password:
 * {@code argon2id(sha256hex(password))}. This single shape is used for every row, so
 * {@link #matches} has one primary code path and new signups and migrated legacy rows
 * are indistinguishable.
 *
 * <p>Why the inner SHA-256? The production table already stores unsalted
 * {@code sha256hex(password)} for ~40k accounts. Wrapping that value lets those rows be
 * upgraded to Argon2id <em>without</em> ever seeing the plaintext (see
 * {@link #migrateSha256Hash}). A fresh signup produces the identical shape because its
 * inner value is computed the same way.
 *
 * <p>Rows that have not yet been migrated are still plain {@code sha256hex}. {@link #matches}
 * verifies those in constant time and {@link #needsRehash} reports that they should be
 * upgraded (the service does this on successful login; a batch migration does it eagerly).
 *
 * <p>Encoded output is a PHC-style string:
 * {@code $argon2id$v=19$m=65536,t=3,p=1$<saltB64>$<hashB64>}. It is self-describing, so the
 * cost parameters can be raised later and old hashes still verify against their own stored
 * parameters.
 */
public final class PasswordHasher {

    /** OWASP 2024 baseline for Argon2id (second recommended option: 64 MiB, t=3, p=1). */
    public static final int DEFAULT_MEMORY_KIB = 64 * 1024;
    public static final int DEFAULT_ITERATIONS = 3;
    public static final int DEFAULT_PARALLELISM = 1;

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;
    private static final int ARGON2_VERSION = Argon2Parameters.ARGON2_VERSION_13; // 0x13 == 19

    private static final SecureRandom RNG = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();
    private static final Base64.Encoder B64_ENC = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder B64_DEC = Base64.getDecoder();

    private final int memoryKib;
    private final int iterations;
    private final int parallelism;

    public PasswordHasher() {
        this(DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM);
    }

    /** Lets tests use cheaper parameters; production should use the no-arg constructor. */
    public PasswordHasher(int memoryKib, int iterations, int parallelism) {
        this.memoryKib = memoryKib;
        this.iterations = iterations;
        this.parallelism = parallelism;
    }

    /** Hashes a plaintext password into the {@code argon2id(sha256hex(password))} format. */
    public String hash(String password) {
        return encode(preImage(password));
    }

    /**
     * Upgrades an existing stored {@code sha256hex} hash to the Argon2id format
     * <em>without</em> the plaintext, for migrating legacy rows.
     */
    public String migrateSha256Hash(String sha256HexHash) {
        return encode(normalizeInner(sha256HexHash).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Verifies a password against a stored value, which may be either the Argon2id format
     * or a legacy {@code sha256hex} hash. Comparison is constant-time; returns {@code false}
     * for null/garbage input rather than throwing.
     */
    public boolean matches(String password, String stored) {
        if (password == null || stored == null) {
            return false;
        }
        if (looksLikeArgon2(stored)) {
            return verifyArgon2(preImage(password), stored);
        }
        if (looksLikeSha256Hex(stored)) {
            byte[] computed = sha256(password);
            byte[] expected;
            try {
                expected = HEX.parseHex(stored.toLowerCase());
            } catch (IllegalArgumentException e) {
                return false;
            }
            return MessageDigest.isEqual(computed, expected);
        }
        return false;
    }

    /** True when a stored value is not yet in the current Argon2id format and should be rehashed. */
    public boolean needsRehash(String stored) {
        return stored == null || !looksLikeArgon2(stored);
    }

    // --- internals ------------------------------------------------------------------------

    /** The value fed to Argon2id: the lowercase SHA-256 hex of the password, as UTF-8 bytes. */
    private byte[] preImage(String password) {
        return HEX.formatHex(sha256(password)).getBytes(StandardCharsets.UTF_8);
    }

    private static String normalizeInner(String sha256HexHash) {
        return sha256HexHash.trim().toLowerCase();
    }

    private String encode(byte[] input) {
        byte[] salt = new byte[SALT_LENGTH];
        RNG.nextBytes(salt);
        byte[] hash = argon2(input, salt, memoryKib, iterations, parallelism, ARGON2_VERSION, HASH_LENGTH);
        return "$argon2id$v=" + ARGON2_VERSION
                + "$m=" + memoryKib + ",t=" + iterations + ",p=" + parallelism
                + "$" + B64_ENC.encodeToString(salt)
                + "$" + B64_ENC.encodeToString(hash);
    }

    private static boolean verifyArgon2(byte[] input, String stored) {
        // $argon2id$v=19$m=..,t=..,p=..$<salt>$<hash>
        String[] parts = stored.split("\\$");
        if (parts.length != 6 || !parts[1].equals("argon2id")) {
            return false;
        }
        try {
            int version = Integer.parseInt(stripPrefix(parts[2], "v="));
            int memory = -1, iters = -1, par = -1;
            for (String kv : parts[3].split(",")) {
                int eq = kv.indexOf('=');
                int value = Integer.parseInt(kv.substring(eq + 1));
                switch (kv.substring(0, eq)) {
                    case "m" -> memory = value;
                    case "t" -> iters = value;
                    case "p" -> par = value;
                    default -> { /* ignore unknown params */ }
                }
            }
            byte[] salt = B64_DEC.decode(parts[4]);
            byte[] expected = B64_DEC.decode(parts[5]);
            if (memory < 0 || iters < 0 || par < 0) {
                return false;
            }
            byte[] actual = argon2(input, salt, memory, iters, par, version, expected.length);
            return MessageDigest.isEqual(actual, expected);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static byte[] argon2(byte[] input, byte[] salt, int memKib, int iters, int par,
                                 int version, int outLen) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(version)
                .withSalt(salt)
                .withMemoryAsKB(memKib)
                .withIterations(iters)
                .withParallelism(par)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[outLen];
        generator.generateBytes(input, out);
        return out;
    }

    private static boolean looksLikeArgon2(String stored) {
        return stored.startsWith("$argon2");
    }

    private static boolean looksLikeSha256Hex(String stored) {
        if (stored.length() != 64) {
            return false;
        }
        for (int i = 0; i < stored.length(); i++) {
            char c = stored.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static String stripPrefix(String s, String prefix) {
        return s.startsWith(prefix) ? s.substring(prefix.length()) : s;
    }

    private static byte[] sha256(String password) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

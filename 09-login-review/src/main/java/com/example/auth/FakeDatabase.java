package com.example.auth;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal in-memory stand-in for the users table. Supports the statement shapes used by
 * the auth module:
 * <pre>
 *   SELECT &lt;cols&gt; FROM users [WHERE [lower(]email[)] = &lt;value&gt;] [LIMIT n]
 *   INSERT INTO users (&lt;cols&gt;) VALUES (&lt;values&gt;) RETURNING &lt;cols&gt;
 *   UPDATE users SET password_hash = &lt;value&gt; WHERE [lower(]email[)] = &lt;value&gt;
 * </pre>
 * where &lt;value&gt; is a {@code ?} placeholder or a single-quoted literal, and a
 * {@code lower(email)} comparison matches case-insensitively.
 */
public class FakeDatabase implements Database {
    private static final Pattern SELECT = Pattern.compile(
            "^SELECT (.+) FROM users(?: WHERE (lower\\()?email\\)? = (\\?|'[^']*'))?(?: LIMIT (\\d+))?$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern INSERT = Pattern.compile(
            "^INSERT INTO users \\((.+)\\) VALUES \\((.+)\\) RETURNING (.+)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern UPDATE = Pattern.compile(
            "^UPDATE users SET password_hash = (\\?|'[^']*') WHERE (lower\\()?email\\)? = (\\?|'[^']*')$",
            Pattern.CASE_INSENSITIVE);

    public record LoggedQuery(String sql, List<Object> params) {
    }

    public final List<Map<String, Object>> users = new ArrayList<>();
    public final List<LoggedQuery> log = new ArrayList<>();
    private long nextId = 1;

    @Override
    public List<Map<String, Object>> query(String sql, Object... params) {
        log.add(new LoggedQuery(sql, Arrays.asList(params)));
        String text = sql.trim().replaceAll("\\s+", " ");
        Placeholders values = new Placeholders(params);

        Matcher select = SELECT.matcher(text);
        if (select.matches()) {
            boolean hasWhere = select.group(3) != null;
            boolean caseInsensitive = select.group(2) != null;
            Object email = hasWhere ? values.resolve(select.group(3)) : null;
            int limit = select.group(4) == null ? Integer.MAX_VALUE : Integer.parseInt(select.group(4));
            return users.stream()
                    .filter(u -> !hasWhere || emailMatches(u.get("email"), email, caseInsensitive))
                    .limit(limit)
                    .map(u -> pick(u, select.group(1)))
                    .toList();
        }

        Matcher insert = INSERT.matcher(text);
        if (insert.matches()) {
            String[] names = insert.group(1).split(",");
            String[] raws = insert.group(2).split(",");
            Map<String, Object> record = new LinkedHashMap<>();
            record.put("id", nextId++);
            for (int i = 0; i < names.length; i++) {
                record.put(names[i].trim(), values.resolve(raws[i].trim()));
            }
            users.add(record);
            return List.of(pick(record, insert.group(3)));
        }

        Matcher update = UPDATE.matcher(text);
        if (update.matches()) {
            Object newHash = values.resolve(update.group(1));
            boolean caseInsensitive = update.group(2) != null;
            Object email = values.resolve(update.group(3));
            for (Map<String, Object> u : users) {
                if (emailMatches(u.get("email"), email, caseInsensitive)) {
                    u.put("password_hash", newHash);
                }
            }
            return List.of();
        }

        throw new IllegalArgumentException("FakeDatabase: unsupported query: " + sql);
    }

    private static boolean emailMatches(Object stored, Object value, boolean caseInsensitive) {
        String s = String.valueOf(stored);
        String v = String.valueOf(value);
        return caseInsensitive ? s.equalsIgnoreCase(v) : s.equals(v);
    }

    private Map<String, Object> pick(Map<String, Object> record, String cols) {
        if (cols.trim().equals("*")) {
            return new LinkedHashMap<>(record);
        }
        Map<String, Object> row = new LinkedHashMap<>();
        for (String col : cols.split(",")) {
            row.put(col.trim(), record.get(col.trim()));
        }
        return row;
    }

    /** Binds each '?' to the next parameter, in the order they appear. */
    private static final class Placeholders {
        private final Object[] params;
        private int next = 0;

        Placeholders(Object[] params) {
            this.params = params;
        }

        Object resolve(String raw) {
            if (raw.equals("?")) {
                return params[next++];
            }
            return raw.substring(1, raw.length() - 1);
        }
    }
}

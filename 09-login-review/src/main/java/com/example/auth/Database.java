package com.example.auth;

import java.util.List;
import java.util.Map;

public interface Database {
    /** Runs a statement; {@code ?} placeholders are bound to {@code params} in order. */
    List<Map<String, Object>> query(String sql, Object... params);
}

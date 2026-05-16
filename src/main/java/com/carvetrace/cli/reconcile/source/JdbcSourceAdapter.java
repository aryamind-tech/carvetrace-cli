/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import javax.sql.DataSource;

/**
 * JDBC-backed {@link SourceAdapter}. Generates {@code SELECT <tx-id-column>, <compare-columns...>,
 * [<time-column>] FROM <table>} and streams the result set.
 *
 * <p>Type coercion : SQL types are mapped to Java {@link String}/{@link Number}/{@link Boolean} as
 * returned by {@link ResultSet#getObject(int)} — the comparison engine handles equivalence (e.g.,
 * {@code BigDecimal} vs {@code String}).
 */
public final class JdbcSourceAdapter implements SourceAdapter {

    private final DataSource dataSource;
    private final String table;
    private final String txIdColumn;
    private final List<String> compareColumns;
    private final List<String> piiColumns;
    private final String timeColumn;
    private final Set<String> availableColumns;
    private Connection currentConnection;

    public JdbcSourceAdapter(
            DataSource dataSource,
            String table,
            String txIdColumn,
            List<String> compareColumns,
            List<String> piiColumns,
            String timeColumn) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
        this.table = Objects.requireNonNull(table, "table");
        this.txIdColumn = Objects.requireNonNull(txIdColumn, "txIdColumn");
        this.compareColumns = List.copyOf(compareColumns);
        this.piiColumns = piiColumns == null ? List.of() : List.copyOf(piiColumns);
        this.timeColumn = timeColumn;
        Set<String> cols = new HashSet<>();
        cols.add(txIdColumn);
        cols.addAll(this.compareColumns);
        cols.addAll(this.piiColumns);
        if (timeColumn != null && !timeColumn.isBlank()) cols.add(timeColumn);
        this.availableColumns = Set.copyOf(cols);
    }

    @Override
    public Iterator<SourceRecord> records() {
        try {
            Connection conn = dataSource.getConnection();
            this.currentConnection = conn;
            boolean includeTime =
                    timeColumn != null
                            && !timeColumn.isBlank()
                            && columnExists(conn, table, timeColumn);
            StringBuilder sb = new StringBuilder("SELECT ");
            sb.append(safe(txIdColumn));
            for (String c : compareColumns) sb.append(", ").append(safe(c));
            for (String c : piiColumns) sb.append(", ").append(safe(c));
            if (includeTime) sb.append(", ").append(safe(timeColumn));
            sb.append(" FROM ").append(safe(table));
            sb.append(" ORDER BY ").append(safe(txIdColumn)).append(" ASC");
            PreparedStatement stmt = conn.prepareStatement(sb.toString());
            ResultSet rs = stmt.executeQuery();
            return new RsIterator(rs, stmt, conn);
        } catch (SQLException e) {
            throw new RuntimeException("JDBC source iteration failed: " + e.getMessage(), e);
        }
    }

    /**
     * Check whether {@code column} exists on {@code tableName} via {@link
     * java.sql.DatabaseMetaData}. Case-insensitive (JDBC drivers vary on default folding).
     */
    private static boolean columnExists(Connection conn, String tableName, String column)
            throws SQLException {
        java.sql.DatabaseMetaData md = conn.getMetaData();
        // Try exact-case + upper-case + lower-case to cover the major JDBC dialects
        for (String t :
                new String[] {tableName, tableName.toUpperCase(), tableName.toLowerCase()}) {
            try (ResultSet rs = md.getColumns(null, null, t, null)) {
                while (rs.next()) {
                    String name = rs.getString("COLUMN_NAME");
                    if (name.equalsIgnoreCase(column)) return true;
                }
            }
        }
        return false;
    }

    @Override
    public Set<String> availableColumns() {
        return availableColumns;
    }

    @Override
    public void close() {
        if (currentConnection != null) {
            try {
                currentConnection.close();
            } catch (SQLException ignored) {
            }
            currentConnection = null;
        }
    }

    /**
     * Whitelist identifier validator. Identifiers from CLI args are trusted (operator-controlled)
     * but we still reject anything outside a safe alphanumeric+underscore+dot set to prevent
     * accidental SQL injection from malformed configs.
     */
    private static String safe(String identifier) {
        if (!identifier.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?")) {
            throw new IllegalArgumentException("invalid SQL identifier: " + identifier);
        }
        return identifier;
    }

    private final class RsIterator implements Iterator<SourceRecord> {
        private final ResultSet rs;
        private final PreparedStatement stmt;
        private final Connection conn;
        private boolean closed;
        private boolean nextLoaded;
        private boolean hasNext;

        RsIterator(ResultSet rs, PreparedStatement stmt, Connection conn) {
            this.rs = rs;
            this.stmt = stmt;
            this.conn = conn;
        }

        @Override
        public boolean hasNext() {
            if (closed) return false;
            if (!nextLoaded) {
                try {
                    hasNext = rs.next();
                    if (!hasNext) closeQuietly();
                } catch (SQLException e) {
                    closeQuietly();
                    throw new RuntimeException("hasNext failed", e);
                }
                nextLoaded = true;
            }
            return hasNext;
        }

        @Override
        public SourceRecord next() {
            if (!hasNext()) throw new NoSuchElementException();
            try {
                String txId = rs.getString(txIdColumn);
                Map<String, Object> values = new LinkedHashMap<>();
                ResultSetMetaData md = rs.getMetaData();
                Optional<Instant> timestamp = Optional.empty();
                for (int i = 1; i <= md.getColumnCount(); i++) {
                    String name = md.getColumnLabel(i);
                    if (name.equalsIgnoreCase(txIdColumn)) continue;
                    Object v = rs.getObject(i);
                    if (timeColumn != null && name.equalsIgnoreCase(timeColumn) && v != null) {
                        if (v instanceof Timestamp ts) timestamp = Optional.of(ts.toInstant());
                        else if (v instanceof java.time.LocalDateTime ldt)
                            timestamp = Optional.of(ldt.toInstant(java.time.ZoneOffset.UTC));
                        else if (v instanceof Instant inst) timestamp = Optional.of(inst);
                    } else {
                        values.put(name.toLowerCase(), v);
                    }
                }
                nextLoaded = false;
                return new SourceRecord(txId, values, timestamp);
            } catch (SQLException e) {
                closeQuietly();
                throw new RuntimeException("row read failed", e);
            }
        }

        private void closeQuietly() {
            if (closed) return;
            closed = true;
            try {
                rs.close();
            } catch (SQLException ignored) {
            }
            try {
                stmt.close();
            } catch (SQLException ignored) {
            }
            try {
                conn.close();
            } catch (SQLException ignored) {
            }
        }
    }
}

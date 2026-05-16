/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JdbcSourceAdapterTest {

    private DataSource ds;

    @BeforeEach
    void newH2() throws SQLException {
        JdbcDataSource d = new JdbcDataSource();
        d.setURL("jdbc:h2:mem:src_" + System.nanoTime() + ";DB_CLOSE_DELAY=-1");
        d.setUser("sa");
        ds = d;
        try (Connection c = ds.getConnection();
                Statement s = c.createStatement()) {
            s.execute(
                    "CREATE TABLE payments (id VARCHAR(50) PRIMARY KEY, amount DECIMAL(10,2),"
                            + " merchant_id VARCHAR(50), created_at TIMESTAMP)");
            s.execute(
                    "INSERT INTO payments VALUES ('tx-1', 100.00, 'm-A', TIMESTAMP '2026-05-13 10:00:00')");
            s.execute(
                    "INSERT INTO payments VALUES ('tx-2', 200.50, 'm-B', TIMESTAMP '2026-05-13 10:01:00')");
            s.execute(
                    "INSERT INTO payments VALUES ('tx-3', 300.00, 'm-A', TIMESTAMP '2026-05-13 10:02:00')");
        }
    }

    @Test
    void basic_select_returns_all_rows() {
        try (JdbcSourceAdapter src =
                new JdbcSourceAdapter(
                        ds,
                        "payments",
                        "id",
                        List.of("amount", "merchant_id"),
                        List.of(),
                        "created_at")) {
            List<SourceRecord> all = new ArrayList<>();
            src.records().forEachRemaining(all::add);
            assertEquals(3, all.size());
            assertEquals("tx-1", all.get(0).txId());
            assertEquals("tx-3", all.get(2).txId());
        }
    }

    @Test
    void records_carry_timestamp_when_time_column_present() {
        try (JdbcSourceAdapter src =
                new JdbcSourceAdapter(
                        ds, "payments", "id", List.of("amount"), List.of(), "created_at")) {
            SourceRecord first = src.records().next();
            assertTrue(first.timestamp().isPresent());
        }
    }

    @Test
    void available_columns_include_compare_pii_time_and_tx_id() {
        try (JdbcSourceAdapter src =
                new JdbcSourceAdapter(
                        ds,
                        "payments",
                        "id",
                        List.of("amount", "merchant_id"),
                        List.of(),
                        "created_at")) {
            var cols = src.availableColumns();
            assertTrue(cols.contains("id"));
            assertTrue(cols.contains("amount"));
            assertTrue(cols.contains("merchant_id"));
            assertTrue(cols.contains("created_at"));
        }
    }

    @Test
    void unknown_table_raises_runtime() {
        JdbcSourceAdapter src =
                new JdbcSourceAdapter(
                        ds, "nonexistent_table", "id", List.of("amount"), List.of(), null);
        assertThrows(RuntimeException.class, src::records);
    }

    @Test
    void find_by_id_returns_optional() {
        try (JdbcSourceAdapter src =
                new JdbcSourceAdapter(
                        ds, "payments", "id", List.of("amount", "merchant_id"), List.of(), null)) {
            var found = src.findById("tx-2");
            assertTrue(found.isPresent());
            assertEquals("tx-2", found.get().txId());
            var missing = src.findById("tx-zzz");
            assertTrue(missing.isEmpty());
        }
    }
}

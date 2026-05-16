/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class ReconcileE2EJdbcH2Test {

    private String h2Url;
    private Connection h2Conn;

    @BeforeEach
    void setup() throws SQLException {
        h2Url =
                "jdbc:h2:mem:rec_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        h2Conn = DriverManager.getConnection(h2Url, "sa", "");
        try (Statement s = h2Conn.createStatement()) {
            s.execute(
                    "CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT,"
                            + " merchant VARCHAR(50))");
        }
    }

    @AfterEach
    void teardown() throws SQLException {
        if (h2Conn != null) h2Conn.close();
    }

    private void seedRows(String... triples) throws SQLException {
        try (Statement s = h2Conn.createStatement()) {
            for (int i = 0; i < triples.length; i += 3) {
                s.execute(
                        "INSERT INTO payments VALUES ('"
                                + triples[i]
                                + "',"
                                + triples[i + 1]
                                + ",'"
                                + triples[i + 2]
                                + "')");
            }
        }
    }

    private Path writeCtp(Path tmp, String json) throws IOException {
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(ctp, json);
        return ctp;
    }

    private int runCli(String... args) {
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    @Test
    void perfect_match_exit_0(@TempDir Path tmp) throws IOException, SQLException {
        seedRows("tx-1", "100", "m-A", "tx-2", "200", "m-B");
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\",\"hlc\":1715600000000},"
                                + "{\"tx_id\":\"tx-2\",\"amount\":200,\"merchant\":\"m-B\",\"hlc\":1715600001000}]");
        Path out = tmp.resolve("report.json");
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", h2Url,
                        "--source-type", "jdbc",
                        "--source-user", "sa",
                        "--source-password", "",
                        "--table", "payments",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount,merchant",
                        "--output", out.toString());
        assertEquals(0, rc);
        assertTrue(Files.exists(out));
        String json = Files.readString(out);
        assertTrue(json.contains("RECONCILIATION_PASSED"));
    }

    @Test
    void missing_proof_exit_1(@TempDir Path tmp) throws IOException, SQLException {
        seedRows("tx-1", "100", "m-A", "tx-2", "200", "m-B", "tx-99", "999", "m-X"); // not in ctp
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\",\"hlc\":1715600000000},"
                                + "{\"tx_id\":\"tx-2\",\"amount\":200,\"merchant\":\"m-B\",\"hlc\":1715600001000}]");
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", h2Url,
                        "--source-type", "jdbc",
                        "--source-user", "sa",
                        "--source-password", "",
                        "--table", "payments",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount,merchant");
        assertEquals(1, rc, "missing proof → exit 1 (gaps)");
    }

    @Test
    void amount_discrepancy_exit_2(@TempDir Path tmp) throws IOException, SQLException {
        seedRows("tx-1", "999", "m-A"); // source has 999, ctp has 100
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\",\"hlc\":1715600000000}]");
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", h2Url,
                        "--source-type", "jdbc",
                        "--source-user", "sa",
                        "--source-password", "",
                        "--table", "payments",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount,merchant");
        assertEquals(2, rc, "amount mismatch → exit 2 (tampering)");
    }

    @Test
    void markdown_output_format(@TempDir Path tmp) throws IOException, SQLException {
        seedRows("tx-1", "100", "m-A");
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\",\"hlc\":1}]");
        Path out = tmp.resolve("report.md");
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", h2Url,
                        "--source-type", "jdbc",
                        "--source-user", "sa",
                        "--source-password", "",
                        "--table", "payments",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount,merchant",
                        "--format", "markdown",
                        "--output", out.toString());
        assertEquals(0, rc);
        String md = Files.readString(out);
        assertTrue(md.contains("# CarveTrace Reconciliation Report"));
        assertTrue(md.contains("RECONCILIATION PASSED"));
    }

    @Test
    void pii_warning_when_keystore_missing(@TempDir Path tmp) throws IOException, SQLException {
        seedRows("tx-1", "100", "m-A");
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\","
                                + "\"customer_id\":\"some-pseudonym\",\"hlc\":1}]");
        // ALTER TABLE to add customer_id column
        try (Statement s = h2Conn.createStatement()) {
            s.execute("ALTER TABLE payments ADD COLUMN customer_id VARCHAR(100) DEFAULT 'cust-A'");
            s.execute("UPDATE payments SET customer_id = 'cust-A' WHERE tx_id = 'tx-1'");
        }
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "--ctp", ctp.toString(),
                        "--source", h2Url,
                        "--source-type", "jdbc",
                        "--source-user", "sa",
                        "--source-password", "",
                        "--table", "payments",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount,merchant",
                        "--pii-columns", "customer_id");
        // PII verification skipped → exit 0 since no other gaps
        assertEquals(0, rc);
        assertTrue(err.toString().contains("PII verification skipped"));
    }
}

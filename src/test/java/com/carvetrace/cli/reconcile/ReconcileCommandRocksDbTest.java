/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * Phase 1.2 — covers the new --carve-data dispatch in {@link ReconcileCommand} : flag mutual
 * exclusion, missing carve-data dir, and a happy-path E2E reconcile against an H2 source.
 */
class ReconcileCommandRocksDbTest {

    private static KeyPair kp;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
    }

    private int run(String... args) {
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    @Test
    void ctp_and_carveData_mutually_exclusive(@TempDir Path tmp) throws IOException {
        Path ctp = tmp.resolve("e.ctp");
        Files.writeString(ctp, "[]");
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        int rc =
                run(
                        "--ctp", ctp.toString(),
                        "--carve-data", carve.toString(),
                        "--source", "x",
                        "--source-type", "csv",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount");
        assertEquals(3, rc, "passing both --ctp and --carve-data MUST exit 3");
    }

    @Test
    void neither_ctp_nor_carveData_required(@TempDir Path tmp) {
        int rc =
                run(
                        "--source", "x",
                        "--source-type", "csv",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount");
        assertEquals(3, rc, "missing both --ctp and --carve-data MUST exit 3");
    }

    @Test
    void carveData_dir_must_exist(@TempDir Path tmp) {
        int rc =
                run(
                        "--carve-data", tmp.resolve("does-not-exist").toString(),
                        "--source", "x",
                        "--source-type", "csv",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount");
        assertEquals(3, rc, "missing carve-data dir MUST exit 3");
    }

    @Test
    void carveData_e2e_jdbc_perfect_match_exit_0(@TempDir Path tmp) throws Exception {
        // 1) Produce 3 events into a real RocksDB
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, tmp, kp)) {
            ctx.writeEvent(
                    "{\"tx_id\":\"t-1\",\"amount\":100}".getBytes(), new byte[32], List.of());
            ctx.writeEvent(
                    "{\"tx_id\":\"t-2\",\"amount\":200}".getBytes(), new byte[32], List.of());
            ctx.writeEvent(
                    "{\"tx_id\":\"t-3\",\"amount\":300}".getBytes(), new byte[32], List.of());
        }

        // 2) Seed the same data into H2
        String h2Url =
                "jdbc:h2:mem:rec_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        try (Connection conn = DriverManager.getConnection(h2Url, "sa", "");
                Statement s = conn.createStatement()) {
            s.execute("CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT)");
            s.execute("INSERT INTO payments VALUES ('t-1', 100)");
            s.execute("INSERT INTO payments VALUES ('t-2', 200)");
            s.execute("INSERT INTO payments VALUES ('t-3', 300)");
        }

        // 3) Run reconcile
        Path out = tmp.resolve("report.json");
        int rc =
                run(
                        "--carve-data",
                        tmp.toString(),
                        "--read-only",
                        "--source",
                        h2Url,
                        "--source-type",
                        "jdbc",
                        "--source-user",
                        "sa",
                        "--source-password",
                        "",
                        "--table",
                        "payments",
                        "--tx-id-column",
                        "tx_id",
                        "--compare-columns",
                        "amount",
                        "--output",
                        out.toString());
        assertEquals(0, rc, "perfect match MUST exit 0");
        assertTrue(Files.exists(out));
        String json = Files.readString(out);
        assertTrue(
                json.contains("RECONCILIATION_PASSED"),
                "report MUST contain the PASSED verdict ; got: "
                        + json.substring(0, Math.min(200, json.length())));
    }

    @Test
    void carveData_e2e_jdbc_amount_tampered_exit_2(@TempDir Path tmp) throws Exception {
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, tmp, kp)) {
            ctx.writeEvent(
                    "{\"tx_id\":\"t-1\",\"amount\":100}".getBytes(), new byte[32], List.of());
        }
        String h2Url =
                "jdbc:h2:mem:rec_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        try (Connection conn = DriverManager.getConnection(h2Url, "sa", "");
                Statement s = conn.createStatement()) {
            s.execute("CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT)");
            s.execute("INSERT INTO payments VALUES ('t-1', 999)"); // tampered
        }
        int rc =
                run(
                        "--carve-data",
                        tmp.toString(),
                        "--read-only",
                        "--source",
                        h2Url,
                        "--source-type",
                        "jdbc",
                        "--source-user",
                        "sa",
                        "--source-password",
                        "",
                        "--table",
                        "payments",
                        "--tx-id-column",
                        "tx_id",
                        "--compare-columns",
                        "amount");
        assertEquals(2, rc, "field-level tamper MUST exit 2");
    }
}

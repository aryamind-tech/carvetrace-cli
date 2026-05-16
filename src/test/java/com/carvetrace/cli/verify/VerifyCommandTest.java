/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.cli.reconcile.ReconcileCommand;
import com.carvetrace.cli.spotlight.SpotlightCommand;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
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
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class VerifyCommandTest {

    private static int run(Object cmd, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(new StringWriter()));
        c.setErr(new PrintWriter(new StringWriter()));
        return c.execute(args);
    }

    private static Path opPem(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
        Path p = dir.resolve("op.pem");
        Files.writeString(p, pem);
        return p;
    }

    private static Path pubPem(Path opPem, Path dir) throws Exception {
        // Derive public from private + write as X.509 PEM.
        java.security.PrivateKey priv =
                com.carvetrace.cli.reconcile.report.PemKeyLoader.loadPrivate(opPem);
        java.security.PublicKey pub =
                com.carvetrace.cli.reconcile.report.PemKeyLoader.publicFromPrivate(priv);
        byte[] x509 = pub.getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(x509);
        String pem = "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
        Path p = dir.resolve("op-pub.pem");
        Files.writeString(p, pem);
        return p;
    }

    @Test
    void verify_recognises_a_signed_report_pdf(@TempDir Path tmp) throws Exception {
        // Produce a chain.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
        }
        // Seed H2.
        String h2Url =
                "jdbc:h2:mem:vc_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        try (Connection c = DriverManager.getConnection(h2Url, "sa", "");
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT)");
            s.execute("INSERT INTO payments VALUES ('a', 1)");
        }
        // Sign a report via reconcile --output-report.
        Path opKey = opPem(tmp);
        Path pubKey = pubPem(opKey, tmp);
        Path reportPdf = tmp.resolve("rep.pdf");
        int rcReconcile =
                run(
                        new ReconcileCommand(),
                        "--carve-data",
                        carve.toString(),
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
                        "--output-report",
                        reportPdf.toString(),
                        "--report-format",
                        "pdf",
                        "--signing-key",
                        opKey.toString());
        assertEquals(0, rcReconcile);

        // Verify it.
        int rc = run(new VerifyCommand(), reportPdf.toString(), "--public-key", pubKey.toString());
        // Verdict is 1 (no TSA anchors yet) — the attestation itself verifies.
        assertEquals(1, rc, "report without TSA anchors MUST return 1 (warnings) ; got " + rc);
    }

    @Test
    void verify_recognises_a_signed_spotlight_pdf(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
            ctx.writeEvent("{\"tx_id\":\"b\",\"amount\":2}".getBytes(), new byte[32], List.of());
        }
        Path proof = tmp.resolve("p.pdf");
        int rcProve =
                run(
                        new SpotlightCommand(),
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "b",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        proof.toString(),
                        "--format",
                        "pdf");
        assertEquals(0, rcProve);

        int rc = run(new VerifyCommand(), proof.toString());
        assertEquals(0, rc, "valid spotlight MUST verify cleanly ; got " + rc);
    }

    @Test
    void verify_unknown_file_format_exits_3(@TempDir Path tmp) throws Exception {
        Path junk = tmp.resolve("junk.bin");
        Files.write(junk, new byte[] {0x00, 0x01, 0x02, 0x03, 0x04, 0x05});
        int rc = run(new VerifyCommand(), junk.toString());
        assertEquals(3, rc);
    }

    @Test
    void verify_missing_file_exits_3(@TempDir Path tmp) {
        int rc = run(new VerifyCommand(), tmp.resolve("nope.pdf").toString());
        assertEquals(3, rc);
    }
}

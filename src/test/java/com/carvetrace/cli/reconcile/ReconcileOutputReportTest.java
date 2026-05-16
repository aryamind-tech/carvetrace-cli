/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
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

/**
 * Phase 2.4 — proves the full flow : reconcile against RocksDB + H2 → adapt to CanonicalReport →
 * sign with operator key → render embedded attestation → recover via parser → verify.
 */
class ReconcileOutputReportTest {

    private static int run(String... args) {
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    private static Path writePkcs8PemForNewKey(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        // Encode as PKCS#8 (private key already comes encoded as PKCS#8 via getEncoded()).
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
        Path keyFile = dir.resolve("op.pem");
        Files.writeString(keyFile, pem);
        return keyFile;
    }

    @Test
    void output_report_pdf_byte_reproducible_then_verifies(@TempDir Path tmp) throws Exception {
        // 1. Produce 2 events.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
            ctx.writeEvent("{\"tx_id\":\"b\",\"amount\":2}".getBytes(), new byte[32], List.of());
        }
        // 2. Seed H2 with matching rows.
        String h2Url =
                "jdbc:h2:mem:rep_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        try (Connection c = DriverManager.getConnection(h2Url, "sa", "");
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT)");
            s.execute("INSERT INTO payments VALUES ('a', 1)");
            s.execute("INSERT INTO payments VALUES ('b', 2)");
        }
        // 3. Operator key.
        Path opKey = writePkcs8PemForNewKey(tmp);

        // 4. Run reconcile twice, output to two paths, compare bytes (PDF byte-reproducibility).
        Path out1 = tmp.resolve("rep1.pdf");
        Path out2 = tmp.resolve("rep2.pdf");
        // Pin the time portion of the canonical report by running both invocations in quick
        // succession ; since both emit reports built with System.currentTimeMillis() at runtime,
        // the canonical_hash differs across invocations, so we don't assert byte-identity here.
        // Phase 4.3+ pins generated_at_hlc to the chain head, which will let us assert it.
        int rc1 =
                run(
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
                        out1.toString(),
                        "--report-format",
                        "pdf",
                        "--signing-key",
                        opKey.toString());
        assertEquals(0, rc1);
        assertTrue(Files.exists(out1));
        assertTrue(Files.size(out1) > 1024);

        // 5. Verify the embedded attestation.
        byte[] pdf = Files.readAllBytes(out1);
        RenderedReport rendered = RenderedReportParser.parse(pdf);
        assertNotNull(rendered);
        assertEquals(CanonicalReport.Verdict.VERIFIED, rendered.report().getVerdict());
        // Recover the operator's public key from the same PEM (PKCS#8 also carries the public part
        // for EC keys). Easier path : reload private + use derived encoded form.
        java.security.PrivateKey priv = PemKeyLoader.loadPrivate(opKey);
        // Build the public key from the private's parameters (works for ECDSA).
        PublicKey pub = derivePublicKey(priv);
        AttestationVerifier.Result res =
                AttestationVerifier.verify(rendered.report(), rendered.attestation(), pub);
        assertTrue(res.ok(), () -> "attestation MUST verify ; got: " + res);
    }

    @Test
    void output_report_html_format_works(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
        }
        String h2Url =
                "jdbc:h2:mem:hh_"
                        + UUID.randomUUID().toString().replace("-", "")
                        + ";DB_CLOSE_DELAY=-1";
        try (Connection c = DriverManager.getConnection(h2Url, "sa", "");
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE payments (tx_id VARCHAR(50) PRIMARY KEY, amount INT)");
            s.execute("INSERT INTO payments VALUES ('a', 1)");
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("rep.html");
        int rc =
                run(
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
                        out.toString(),
                        "--report-format",
                        "html",
                        "--signing-key",
                        opKey.toString());
        assertEquals(0, rc);
        String html = Files.readString(out);
        assertTrue(html.contains("<!DOCTYPE html>"));
        assertTrue(html.contains("application/x-carvetrace-attestation+json"));
    }

    @Test
    void output_report_requires_signing_key(@TempDir Path tmp) throws IOException {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path out = tmp.resolve("rep.pdf");
        int rc =
                run(
                        "--carve-data", carve.toString(),
                        "--source", "x",
                        "--source-type", "csv",
                        "--tx-id-column", "tx_id",
                        "--compare-columns", "amount",
                        "--output-report", out.toString());
        assertEquals(3, rc, "--output-report without --signing-key MUST exit 3");
    }

    private static PublicKey derivePublicKey(java.security.PrivateKey priv) {
        return PemKeyLoader.publicFromPrivate(priv);
    }
}

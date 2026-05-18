/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class ReportCommandTest {

    private static int run(String... args) {
        CommandLine cmd = new CommandLine(new ReportCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    private static Path writePkcs8PemForNewKey(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
        Path keyFile = dir.resolve("op.pem");
        Files.writeString(keyFile, pem);
        // SEC-007 : PemKeyLoader hard-refuses world-readable PEM. Test fixtures use TempDir
        // which defaults to umask 022 → 644 ; tighten to 600 to mimic production deployments.
        try {
            java.nio.file.Files.setPosixFilePermissions(
                    keyFile,
                    java.util.EnumSet.of(
                            java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                            java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX filesystem (Windows test runner) — let PemKeyLoader skip the check
        }
        return keyFile;
    }

    @Test
    void report_pdf_e2e_signed_and_verifies(@TempDir Path tmp) throws Exception {
        // Produce events.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            for (int i = 0; i < 5; i++) {
                ctx.writeEvent(("e-" + i).getBytes(), new byte[32], List.of());
            }
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("monthly.pdf");

        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        out.toString(),
                        "--format",
                        "pdf",
                        "--allow-no-tsa");
        assertEquals(0, rc, "report MUST exit 0 on a healthy chain");
        assertTrue(Files.exists(out));
        assertTrue(Files.size(out) > 1024);

        // Verify embedded attestation.
        byte[] pdf = Files.readAllBytes(out);
        RenderedReport rendered = RenderedReportParser.parse(pdf);
        assertEquals(CanonicalReport.Verdict.VERIFIED, rendered.report().getVerdict());
        assertEquals(5L, rendered.report().getEventsCount());
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(opKey));
        AttestationVerifier.Result res =
                AttestationVerifier.verify(rendered.report(), rendered.attestation(), pub);
        assertTrue(res.ok(), () -> "attestation MUST verify ; got: " + res);
    }

    @Test
    void report_html_format_works(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("solo".getBytes(), new byte[32], List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("rep.html");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        out.toString(),
                        "--format",
                        "html",
                        "--allow-no-tsa");
        assertEquals(0, rc);
        String html = Files.readString(out);
        assertTrue(html.contains("CarveTrace Reconciliation Report"));
        assertTrue(html.contains("application/x-carvetrace-attestation+json"));
    }

    @Test
    void report_empty_period_exits_3(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("e".getBytes(), new byte[32], List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("empty.pdf");
        // Filter to a future period with no events.
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        out.toString(),
                        "--since",
                        "2099-01-01T00:00:00Z",
                        "--allow-no-tsa");
        assertEquals(3, rc, "empty period MUST exit 3 (refuse to sign empty report)");
    }

    @Test
    void report_missing_carve_data_exits_3(@TempDir Path tmp) throws Exception {
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("nope.pdf");
        int rc =
                run(
                        "--carve-data", tmp.resolve("does-not-exist").toString(),
                        "--signing-key", opKey.toString(),
                        "--output", out.toString());
        assertEquals(3, rc);
    }

    @Test
    void report_unknown_format_exits_3(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("e".getBytes(), new byte[32], List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("x.bogus");
        int rc =
                run(
                        "--carve-data", carve.toString(),
                        "--signing-key", opKey.toString(),
                        "--output", out.toString(),
                        "--format", "bogus");
        assertEquals(3, rc);
    }
}

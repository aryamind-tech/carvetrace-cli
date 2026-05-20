/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.aiact.ModelRegisterCommand;
import com.carvetrace.cli.article12.AiEvidenceCoverageReportCommand;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CARVETRACE.V04.VERIFIER_BRANDING Étape 2 — proves that a generated bundle is
 * SELF-CONTAINED-VERIFIABLE : the operator extracts it, runs {@code node
 * verification/verify-cli.mjs}, sees VERIFIED. No download, no JAR, no Java verifier, no network.
 *
 * <p>This is the test that proves Path α actually worked. The {@link BundleIntegrationTest}
 * structure-checks confirm the right files are embedded ; this test runs the embedded verifier
 * end-to-end against a freshly generated bundle.
 *
 * <p><b>Test gate</b> : skipped automatically if Node 17+ isn't on PATH (CI environments without
 * Node ; pure-Java CI flows). The {@link #nodeAvailable()} probe just exec's {@code node
 * --version}.
 */
class BundleSelfContainedVerifiabilityTest {

    @Test
    @EnabledIf("nodeAvailable")
    void freshly_generated_bundle_verifies_via_its_own_embedded_node_runner(@TempDir Path tmp)
            throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 2);

        Path bundle = tmp.resolve("self-contained.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--producer-id",
                        "self-contained-test");
        assertEquals(0, rc, () -> "bundle generation must succeed. stderr : " + se);

        // Extract bundle into a temp dir (mirrors what an external auditor would do).
        Path extracted = tmp.resolve("extracted");
        Files.createDirectories(extracted);
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            var it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                if (e.isDirectory()) continue;
                Path target = extracted.resolve(e.getName());
                Files.createDirectories(target.getParent());
                try (var in = zf.getInputStream(e)) {
                    Files.copy(in, target);
                }
            }
        }

        // Run the EMBEDDED verify-cli.mjs against the bundle. This is the path an external
        // auditor with zero CarveTrace tooling installed (just Node) would take.
        Path runner = extracted.resolve("verification/verify-cli.mjs");
        assertTrue(Files.exists(runner), "embedded Node runner must exist at " + runner);
        ProcessBuilder pb = new ProcessBuilder("node", runner.toString(), bundle.toString());
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        String output = new String(proc.getInputStream().readAllBytes());
        int exit = proc.waitFor();
        assertEquals(
                0,
                exit,
                () ->
                        "embedded verify-cli.mjs must exit 0 (VERIFIED) on a freshly generated"
                                + " bundle. Output :\n"
                                + output);
        assertTrue(
                output.contains("Overall : VERIFIED"),
                () -> "expected 'Overall : VERIFIED' in runner output. Got :\n" + output);
        assertTrue(
                output.contains("manifest.signature : OK"),
                () -> "expected manifest.signature check. Got :\n" + output);
        assertTrue(
                output.contains("embedded report attestation : OK"),
                () ->
                        "expected report attestation check (Phase 05 schema-string fix +"
                                + " Path α unification working together). Got :\n"
                                + output);
        // Honesty parity : verdict must scope what ISN'T verified (per-event sigs, TSA tokens).
        assertTrue(
                output.contains("Not yet verified by this tool"),
                () ->
                        "verdict must surface the v0.5 deferred-layers honesty block ; this is"
                                + " the Phase 4a non-regression. Got :\n"
                                + output);
    }

    @Test
    @EnabledIf("nodeAvailable")
    void tampered_bundle_FAILS_via_embedded_runner(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 1);

        Path bundle = tmp.resolve("tamper-test.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        run(
                new AiEvidenceCoverageReportCommand(),
                so,
                se,
                "--carve-data",
                carve.toString(),
                "--read-only",
                "--signing-key",
                key.toString(),
                "--output",
                bundle.toString(),
                "--format",
                "bundle",
                "--producer-id",
                "tamper-test");

        // Extract + tamper : flip a byte in report.pdf, re-zip.
        Path extracted = tmp.resolve("extracted-tampered");
        Files.createDirectories(extracted);
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            var it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                if (e.isDirectory()) continue;
                Path target = extracted.resolve(e.getName());
                Files.createDirectories(target.getParent());
                try (var in = zf.getInputStream(e)) {
                    Files.copy(in, target);
                }
            }
        }
        Path pdf = extracted.resolve("report.pdf");
        byte[] pdfBytes = Files.readAllBytes(pdf);
        pdfBytes[0] ^= (byte) 0xff;
        Files.write(pdf, pdfBytes);

        // Re-zip into a new bundle path.
        Path tamperedZip = tmp.resolve("tampered.zip");
        try (var zos =
                new java.util.zip.ZipOutputStream(
                        Files.newOutputStream(tamperedZip),
                        java.nio.charset.StandardCharsets.UTF_8)) {
            try (var walk = Files.walk(extracted)) {
                walk.filter(Files::isRegularFile)
                        .forEach(
                                p -> {
                                    String rel =
                                            extracted.relativize(p).toString().replace('\\', '/');
                                    try {
                                        var entry = new ZipEntry(rel);
                                        entry.setTime(0L);
                                        zos.putNextEntry(entry);
                                        zos.write(Files.readAllBytes(p));
                                        zos.closeEntry();
                                    } catch (Exception ex) {
                                        throw new RuntimeException(ex);
                                    }
                                });
            }
        }

        // Run embedded runner against the tampered ZIP — MUST fail with exit code != 0.
        Path runner = extracted.resolve("verification/verify-cli.mjs");
        ProcessBuilder pb = new ProcessBuilder("node", runner.toString(), tamperedZip.toString());
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        String output = new String(proc.getInputStream().readAllBytes());
        int exit = proc.waitFor();
        assertTrue(
                exit != 0, () -> "tampered bundle MUST exit non-zero. Got 0. Output :\n" + output);
        assertTrue(
                output.contains("Overall : FAILED"),
                () -> "expected 'Overall : FAILED'. Got :\n" + output);
    }

    /** Used by {@link EnabledIf} — auto-skip in environments without Node. */
    static boolean nodeAvailable() {
        try {
            Process p = new ProcessBuilder("node", "--version").start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    // ----- helpers (mirror BundleIntegrationTest) -----

    private static void seedEvents(Path carve, Path key, int n) throws Exception {
        for (int i = 0; i < n; i++) {
            StringWriter so = new StringWriter();
            StringWriter se = new StringWriter();
            int rc =
                    run(
                            new ModelRegisterCommand(),
                            so,
                            se,
                            "--carve-data",
                            carve.toString(),
                            "--signing-key",
                            key.toString(),
                            "--model-id",
                            "self-contained-" + i,
                            "--version",
                            "1.0." + i,
                            "--version-hash",
                            "a".repeat(64),
                            "--framework",
                            "pytorch",
                            "--domain",
                            "essential_services",
                            "--status",
                            "ACTIVE",
                            "--operator-org-id",
                            "self-contained-org");
            if (rc != 0) throw new AssertionError("seed event " + i + " failed : " + se);
        }
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    private static Path writePem(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        String b64 =
                Base64.getMimeEncoder(64, "\n".getBytes())
                        .encodeToString(kp.getPrivate().getEncoded());
        Path key = dir.resolve("op.pem");
        Files.writeString(
                key, "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n");
        return key;
    }

    // Suppress unused-import warning for HashSet/Set kept for symmetry with BundleIntegrationTest.
    @SuppressWarnings("unused")
    private static final Set<String> UNUSED = new HashSet<>();
}

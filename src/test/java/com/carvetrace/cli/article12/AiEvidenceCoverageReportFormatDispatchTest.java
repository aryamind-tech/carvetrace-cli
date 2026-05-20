/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.aiact.ModelRegisterCommand;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 5 — end-to-end CLI dispatch test for {@code coverage-report
 * --format <fmt>} across every non-proto format INCLUDING xml.
 *
 * <p><b>Why xml is here (Phase 4a precedent)</b> : the latent dispatch bug surfaced in Phase 4a was
 * hidden because the audit command had no parameterized format test. Phase 5 adds {@code xml} to
 * both shapes' dispatch. The xml branch is included in this parameterized run for both
 * coverage-report (here) and decision-audit-report (extended sibling test) so any future
 * dispatch-signature mistake on xml fails at test time, not customer time.
 *
 * <p>PDF excluded for CLI test perf (OpenHTMLToPDF + PDFBox add >3s per render) ; PDF byte
 * reproducibility is covered by {@code AiEvidenceCoverageRenderersTest} in {@code
 * carvetrace-verify} (Phase 4b).
 *
 * <p>Includes the Q1 smart-error test : invoking {@code coverage-report --source-name foo} (a
 * reconcile-specific flag) MUST exit non-zero with a helpful error pointing at {@code
 * reconcile-report}.
 */
class AiEvidenceCoverageReportFormatDispatchTest {

    @ParameterizedTest
    @ValueSource(strings = {"html", "markdown", "json", "xml", "bundle"})
    void coverage_report_dispatches_to_non_proto_renderer_without_throwing(
            String format, @TempDir Path tmp) throws Exception {
        // CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — bundle added to the parameterized dispatch
        // set per operator Q2 directive ("e2e dispatch test for bundle format : non-negotiable on
        // each command that supports it"). Same latent-bug-986604a lesson : every new format
        // branch in the switch dispatch needs an e2e exercise.
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedOneEvent(carve, key);

        // The bundle format writes a .zip ; other formats use the format extension.
        String ext = "bundle".equals(format) ? "zip" : format;
        Path output = tmp.resolve("coverage-report." + ext);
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
                        output.toString(),
                        "--format",
                        format,
                        "--producer-id",
                        "dispatch-coverage-" + format);

        assertEquals(
                0, rc, () -> "coverage-report --format " + format + " MUST exit 0. stderr : " + se);
        assertTrue(Files.exists(output));
        assertTrue(Files.size(output) > 0L, "output for format " + format + " must be non-empty");
    }

    @Test
    void coverage_report_with_source_name_emits_smart_error_pointing_at_reconcile(@TempDir Path tmp)
            throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedOneEvent(carve, key);

        Path output = tmp.resolve("should-not-be-written.bin");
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
                        output.toString(),
                        // Reconcile-specific flag — smart error should fire BEFORE chain walk.
                        "--source-name",
                        "some-source");
        assertNotEquals(0, rc, "smart-error MUST exit non-zero, got rc=" + rc);
        String err = se.toString();
        assertTrue(
                err.contains("reconcile-report"),
                () ->
                        "stderr must mention 'reconcile-report' as the redirect target. err : "
                                + err);
        assertTrue(
                err.contains("--source-name"),
                () -> "stderr must name the offending flag. err : " + err);
        assertTrue(
                !Files.exists(output) || Files.size(output) == 0L,
                "output file MUST NOT be written when smart-error fires");
    }

    @Test
    void coverage_report_default_privacy_mode_is_internal(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedOneEvent(carve, key);

        Path output = tmp.resolve("coverage-internal.proto");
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
                        output.toString(),
                        "--format",
                        "proto");
        assertEquals(0, rc, () -> "default flags must succeed. stderr : " + se);

        com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport r =
                com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport.parseFrom(
                        Files.readAllBytes(output));
        assertEquals(
                "internal",
                r.getPrivacyMode(),
                "Q2 — default privacy mode MUST be 'internal' (operator sees their own data)");
    }

    private static void seedOneEvent(Path carve, Path key) throws Exception {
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
                        "coverage-test-model",
                        "--version",
                        "1.0.0",
                        "--version-hash",
                        "a".repeat(64),
                        "--framework",
                        "pytorch",
                        "--domain",
                        "essential_services",
                        "--status",
                        "ACTIVE",
                        "--operator-org-id",
                        "test-org");
        assertEquals(0, rc, () -> "seed event must succeed : " + se);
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
}

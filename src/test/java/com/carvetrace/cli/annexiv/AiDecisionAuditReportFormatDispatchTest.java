/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 4a — end-to-end CLI dispatch test for {@code
 * decision-audit-report --format <fmt>} across every non-proto format.
 *
 * <p><b>Why this exists</b> : pre-Phase-4a, {@code AiDecisionAuditReportCommand.render(fmt, s)}
 * dispatched to the 4 audit renderers via {@code Class.forName().getMethod("render",
 * AiDecisionAuditReport.class)}. The renderers actually expect the wrapper record {@code
 * RenderedAiDecisionAuditReport}, so the reflection lookup threw {@code NoSuchMethodException} at
 * runtime — meaning {@code decision-audit-report --format html|pdf|markdown|json} was BROKEN IN
 * PRODUCTION since the very first ship of the AnnexIvReportCommand (commit {@code 986604a} in
 * 2026-04). The bug survived REBRAND Phase 3 ({@code 29f5b95}) and RICH_REPORTS Phase 3 ({@code
 * b8fe9c2}) because the type-rename sed flipped {@code AnnexIvAuditTrailSupplement} → {@code
 * AiDecisionAuditReport} but did not touch the wrong method-signature lookup.
 *
 * <p><b>Why no test caught it</b> : the existing {@code AiDecisionAuditReportCommandTest} only
 * exercised {@code --format proto} (the bypass path that doesn't hit the reflection dispatch). No
 * test ever asked for an HTML / PDF / Markdown / JSON rendered output, so the dispatch failure
 * never surfaced. Compounded by checkstyle binding to the verify phase (not the test phase) and
 * pre-push validation using {@code mvn test} instead of {@code mvn clean install} — the
 * verify-level CLI invocation gap let it through.
 *
 * <p><b>This test guarantees</b> the hardcoded {@code switch} dispatch added in Phase 4a cannot
 * silently regress to a similar lookup mistake : every non-proto format MUST produce non-empty
 * output bytes with rc=0.
 *
 * <p>PDF format intentionally excluded — OpenHTMLToPDF + PDFBox add &gt;3s per render which would
 * slow the CLI test suite. PDF rendering is covered by {@code
 * AiDecisionAuditRenderersTest.pdf_render_is_byte_reproducible} in {@code carvetrace-verify}.
 */
class AiDecisionAuditReportFormatDispatchTest {

    @ParameterizedTest
    @ValueSource(strings = {"html", "markdown", "json"})
    void decision_audit_report_dispatches_to_non_proto_renderer_without_throwing(
            String format, @TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);

        // Seed the chain with one event so the report has content to summarise.
        StringWriter regOut = new StringWriter();
        StringWriter regErr = new StringWriter();
        int regRc =
                run(
                        new ModelRegisterCommand(),
                        regOut,
                        regErr,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "dispatch-test-model",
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
                        "acme-finance");
        assertEquals(0, regRc, () -> "seed event must succeed : " + regErr);

        // Run decision-audit-report with the format under test — this is the dispatch path.
        Path output = tmp.resolve("audit-report." + format);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiDecisionAuditReportCommand(),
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
                        "dispatch-test",
                        "--producer-display-name",
                        "Dispatch Test",
                        "--operator-org-id",
                        "test-org",
                        "--shard-id",
                        "0",
                        "--source-name",
                        "dispatch-test-source",
                        "--supplement-id",
                        "supp-dispatch-" + format);

        assertEquals(
                0,
                rc,
                () ->
                        "decision-audit-report --format "
                                + format
                                + " MUST exit 0 (would catch the pre-Phase-4a NoSuchMethodException"
                                + " latent bug). stderr : "
                                + se);
        assertTrue(Files.exists(output), () -> "output file MUST exist for format " + format);
        long size = Files.size(output);
        assertTrue(
                size > 0L,
                () ->
                        "output for format "
                                + format
                                + " MUST be non-empty (was "
                                + size
                                + " bytes)");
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

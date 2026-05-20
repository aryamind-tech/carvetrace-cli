/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.aiact.ModelRegisterCommand;
import com.carvetrace.cli.annexiv.AiDecisionAuditReportCommand;
import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.pro.spring.tsa.RocksDbTsaAnchorStore;
import com.google.protobuf.ByteString;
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
import picocli.CommandLine;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 6.2 — TsaCoverage truth contract tests.
 *
 * <p>Phase 5 shipped {@code coverage-report} + {@code decision-audit-report} with rich layers, but
 * passed {@code List.of()} as the anchors argument to {@code RichReportComputer.compute()} —
 * producing a {@code TsaCoverage} with {@code anchor_count=0 / coverage_fraction=0%} that the
 * renderers faithfully displayed. Phase 6.1 fixed the wiring (load real anchors via {@code
 * TsaAnchorStoreReader}) AND added the honest-skip path (don't attach {@code tsa_coverage} to the
 * builder when no anchor source provided ; renderer omits the section).
 *
 * <p>This class pins the contract that 6.1 wiring restored :
 *
 * <ul>
 *   <li><b>real-anchors path</b> : a chain + an anchor store with anchors covering the range →
 *       produced report has {@code hasTsaCoverage() == true} AND {@code anchor_count > 0} AND
 *       {@code coverage_fraction > 0}.
 *   <li><b>honest-skip path</b> : the same chain WITHOUT {@code --tsa-anchor-store-dir} → produced
 *       report has {@code hasTsaCoverage() == false} (section absent, NOT "0%").
 * </ul>
 *
 * <p>Without these tests a future refactor could silently re-break the anchor wiring (the pattern
 * that let the {@code 986604a} latent dispatch bug survive 3 commits). One test per command per
 * path = 4 tests total.
 */
class TsaCoverageContractTest {

    // ------------------------------------------------------------------
    // coverage-report : real anchors path + honest-skip path
    // ------------------------------------------------------------------

    @Test
    void coverage_report_with_anchor_store_dir_populates_tsa_coverage_with_real_numbers(
            @TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 5);
        Path anchorStore = createAnchorStore(tmp, /* covers 0..10 */ 0L, 10L);

        Path output = tmp.resolve("coverage-tsa-populated.proto");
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
                        "proto",
                        "--tsa-anchor-store-dir",
                        anchorStore.toString());
        assertEquals(0, rc, () -> "stderr : " + se);

        AiEvidenceCoverageReport report =
                AiEvidenceCoverageReport.parseFrom(Files.readAllBytes(output));
        assertTrue(report.hasTsaCoverage(), "tsa_coverage MUST be set when anchor store loaded");
        assertTrue(
                report.getTsaCoverage().getAnchorCount() > 0,
                "anchor_count MUST be > 0 (was " + report.getTsaCoverage().getAnchorCount() + ")");
        assertTrue(
                report.getTsaCoverage().getCoverageFraction() > 0.0,
                "coverage_fraction MUST be > 0 (was "
                        + report.getTsaCoverage().getCoverageFraction()
                        + ")");
        assertEquals(
                "configured",
                report.getTsaCoverage().getCadence(),
                "cadence MUST be 'configured' when anchors loaded from store");
    }

    @Test
    void coverage_report_without_anchor_flag_omits_tsa_coverage_section(@TempDir Path tmp)
            throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 3);

        Path output = tmp.resolve("coverage-tsa-absent.proto");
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
        assertEquals(0, rc, () -> "stderr : " + se);

        AiEvidenceCoverageReport report =
                AiEvidenceCoverageReport.parseFrom(Files.readAllBytes(output));
        assertFalse(
                report.hasTsaCoverage(),
                "tsa_coverage MUST be absent when no anchor source provided (honest skip, NOT"
                        + " a misleading 0% rendering)");
    }

    // ------------------------------------------------------------------
    // decision-audit-report : real anchors path + honest-skip path
    // ------------------------------------------------------------------

    @Test
    void audit_report_with_anchor_store_dir_populates_tsa_coverage_with_real_numbers(
            @TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 5);
        Path anchorStore = createAnchorStore(tmp, 0L, 10L);

        Path output = tmp.resolve("audit-tsa-populated.proto");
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
                        "proto",
                        "--producer-id",
                        "audit-tsa-test",
                        "--producer-display-name",
                        "Audit TSA",
                        "--operator-org-id",
                        "test-org",
                        "--shard-id",
                        "0",
                        "--source-name",
                        "test",
                        "--supplement-id",
                        "supp-audit-tsa",
                        "--tsa-anchor-store-dir",
                        anchorStore.toString());
        assertEquals(0, rc, () -> "stderr : " + se);

        AiDecisionAuditReport report = AiDecisionAuditReport.parseFrom(Files.readAllBytes(output));
        assertTrue(report.hasTsaCoverage(), "audit tsa_coverage MUST be set with anchors");
        assertTrue(report.getTsaCoverage().getAnchorCount() > 0, "audit anchor_count MUST be > 0");
        assertTrue(
                report.getTsaCoverage().getCoverageFraction() > 0.0,
                "audit coverage_fraction MUST be > 0");
    }

    @Test
    void audit_report_without_anchor_flags_omits_tsa_coverage_section(@TempDir Path tmp)
            throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 3);

        Path output = tmp.resolve("audit-tsa-absent.proto");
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
                        "proto",
                        "--producer-id",
                        "audit-tsa-absent",
                        "--producer-display-name",
                        "Audit No TSA",
                        "--operator-org-id",
                        "test-org",
                        "--shard-id",
                        "0",
                        "--source-name",
                        "test",
                        "--supplement-id",
                        "supp-audit-no-tsa");
        assertEquals(0, rc, () -> "stderr : " + se);

        AiDecisionAuditReport report = AiDecisionAuditReport.parseFrom(Files.readAllBytes(output));
        assertFalse(
                report.hasTsaCoverage(),
                "audit tsa_coverage MUST be absent when no anchor source provided");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Build a minimal TSA anchor store with 2 anchors covering the given chain_seq range using the
     * PRODUCTION {@link RocksDbTsaAnchorStore} writer (from {@code
     * carvetrace-sdk-spring-boot-starter}). NOT a JNI-direct format reimplementation — if the
     * writer's key format ever drifts the test setup itself fails before any assertion is reached,
     * so the contract tests inherit the writer↔reader format guarantee that {@code
     * TsaAnchorWriterReaderCrossCompatTest} pins. Avoids the "fixture reimplemented the format and
     * got out of sync with prod" trap (TD-001 lineage).
     */
    private static Path createAnchorStore(Path tmp, long coversFrom, long coversTo)
            throws Exception {
        Path storePath = tmp.resolve("anchor-store");
        try (RocksDbTsaAnchorStore writer = RocksDbTsaAnchorStore.open(storePath)) {
            for (int i = 0; i < 2; i++) {
                long subFrom = coversFrom + i * 5L;
                long subTo = subFrom + 5L;
                TsaAnchor anchor =
                        TsaAnchor.newBuilder()
                                .setAnchorTimeHlc(1_700_000_000_000L + i)
                                .setChainHeadAtAnchor(ByteString.copyFrom(fill32((byte) (i + 1))))
                                .setTsaTokenDer(ByteString.copyFrom(new byte[64]))
                                .setTsaProvider("test-tsa-" + i)
                                .setCoversChainSeqFrom(subFrom)
                                .setCoversChainSeqTo(subTo)
                                .build();
                writer.persistFreshAnchor(anchor);
            }
        }
        return storePath;
    }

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
                            "tsa-seed-" + i,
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
                            "test-org");
            if (rc != 0) throw new AssertionError("seed " + i + " : " + se);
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

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }
}

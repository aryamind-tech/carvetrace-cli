/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.render;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.ReconcileReport;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MarkdownReportRendererTest {

    @Test
    void render_passed_includes_verdict_section() throws IOException {
        ReconcileReport r =
                new ReconcileReport(
                        "0.1.0",
                        Instant.parse("2026-05-14T11:23:45Z"),
                        "evidence.ctp",
                        new ReconcileReport.SourceDescriptor("jdbc", "jdbc:h2:mem", "payments"),
                        new ReconcileReport.Summary(10, 10, 10, 0, 0, 0, 0, "completed"),
                        List.of(),
                        List.of(),
                        List.of(),
                        List.of(),
                        "RECONCILIATION_PASSED",
                        0);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new MarkdownReportRenderer().render(r, baos);
        String md = baos.toString();
        assertTrue(md.contains("# CarveTrace Reconciliation Report"));
        assertTrue(md.contains("**RECONCILIATION PASSED**"));
        assertTrue(md.contains("| Matched | 10 |"));
    }

    @Test
    void render_with_gaps_includes_missing_proof_section() throws IOException {
        ReconcileReport r =
                new ReconcileReport(
                        "0.1.0",
                        Instant.parse("2026-05-14T11:23:45Z"),
                        "evidence.ctp",
                        new ReconcileReport.SourceDescriptor("csv", "/tmp/data.csv", ""),
                        new ReconcileReport.Summary(9, 10, 9, 1, 0, 0, 0, "not_applicable"),
                        List.of(
                                new ReconcileReport.MissingProofEntry(
                                        "tx-99", Map.of("amount", "150", "merchant", "m-X"))),
                        List.of(),
                        List.of(),
                        List.of(),
                        "RECONCILIATION_PASSED_WITH_1_GAPS",
                        1);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new MarkdownReportRenderer().render(r, baos);
        String md = baos.toString();
        assertTrue(md.contains("## Missing Proof"));
        assertTrue(md.contains("### tx-99"));
        assertTrue(md.contains("- **amount:** 150"));
    }

    @Test
    void render_tampering_includes_table() throws IOException {
        ReconcileReport r =
                new ReconcileReport(
                        "0.1.0",
                        Instant.parse("2026-05-14T11:23:45Z"),
                        "evidence.ctp",
                        new ReconcileReport.SourceDescriptor("jdbc", "jdbc:h2:mem", "payments"),
                        new ReconcileReport.Summary(10, 10, 10, 0, 0, 1, 0, "completed"),
                        List.of(),
                        List.of(),
                        List.of(
                                new ReconcileReport.TamperingEntry(
                                        "tx-1", "amount", "100", "999", false)),
                        List.of(),
                        "TAMPERING_DETECTED_1_CASES",
                        2);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new MarkdownReportRenderer().render(r, baos);
        String md = baos.toString();
        assertTrue(md.contains("## Tampering Detected"));
        assertTrue(md.contains("**TAMPERING DETECTED**"));
        assertTrue(md.contains("| tx-1 | amount | 100 | 999 | no |"));
    }
}

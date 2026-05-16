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

class JsonReportRendererTest {

    private ReconcileReport reportPassed() {
        return new ReconcileReport(
                "0.1.0",
                Instant.parse("2026-05-14T11:23:45Z"),
                "evidence.ctp",
                new ReconcileReport.SourceDescriptor("jdbc", "jdbc:h2:mem:test", "payments"),
                new ReconcileReport.Summary(10, 10, 10, 0, 0, 0, 0, "completed"),
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                "RECONCILIATION_PASSED",
                0);
    }

    @Test
    void render_passed_includes_summary_and_verdict() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new JsonReportRenderer().render(reportPassed(), baos);
        String json = baos.toString();
        assertTrue(json.contains("\"exitCode\" : 0"));
        assertTrue(json.contains("RECONCILIATION_PASSED"));
        assertTrue(json.contains("\"matched\" : 10"));
    }

    @Test
    void render_passed_with_gaps_includes_missing_proof() throws IOException {
        ReconcileReport r =
                new ReconcileReport(
                        "0.1.0",
                        Instant.parse("2026-05-14T11:23:45Z"),
                        "evidence.ctp",
                        new ReconcileReport.SourceDescriptor("csv", "/tmp/data.csv", ""),
                        new ReconcileReport.Summary(9, 10, 9, 1, 0, 0, 0, "not_applicable"),
                        List.of(
                                new ReconcileReport.MissingProofEntry(
                                        "tx-99", Map.of("amount", "150"))),
                        List.of(),
                        List.of(),
                        List.of(),
                        "RECONCILIATION_PASSED_WITH_1_GAPS",
                        1);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new JsonReportRenderer().render(r, baos);
        String json = baos.toString();
        assertTrue(json.contains("\"exitCode\" : 1"));
        assertTrue(json.contains("tx-99"));
        assertTrue(json.contains("missingProofCount"));
    }

    @Test
    void render_tampering_includes_pseudonyms_not_raw_pii() throws IOException {
        ReconcileReport r =
                new ReconcileReport(
                        "0.1.0",
                        Instant.parse("2026-05-14T11:23:45Z"),
                        "evidence.ctp",
                        new ReconcileReport.SourceDescriptor(
                                "jdbc", "jdbc:h2:mem:test", "payments"),
                        new ReconcileReport.Summary(10, 10, 10, 0, 0, 1, 0, "completed"),
                        List.of(),
                        List.of(),
                        List.of(
                                new ReconcileReport.TamperingEntry(
                                        "tx-1",
                                        "customer_id",
                                        "customer_id:abc123",
                                        "customer_id:def456",
                                        true)),
                        List.of(),
                        "TAMPERING_DETECTED_1_CASES",
                        2);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new JsonReportRenderer().render(r, baos);
        String json = baos.toString();
        assertTrue(json.contains("\"exitCode\" : 2"));
        assertTrue(json.contains("TAMPERING_DETECTED"));
        assertTrue(json.contains("customer_id:abc123"));
        assertTrue(json.contains("\"piiField\" : true"));
    }

    @Test
    void instant_serialized_as_iso8601_string() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new JsonReportRenderer().render(reportPassed(), baos);
        String json = baos.toString();
        // Should be ISO-8601, not numeric epoch
        assertTrue(
                json.contains("2026-05-14T11:23:45"),
                "Instant should serialize as ISO-8601: " + json);
    }
}

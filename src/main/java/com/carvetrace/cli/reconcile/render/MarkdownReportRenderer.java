/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.render;

import com.carvetrace.cli.reconcile.ReconcileReport;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

/**
 * Renders a {@link ReconcileReport} as a human-readable Markdown report. Format documented in the
 * RECONCILE.SHIP spec.
 */
public final class MarkdownReportRenderer implements ReportRenderer {

    @Override
    public void render(ReconcileReport report, OutputStream out) throws IOException {
        PrintWriter w =
                new PrintWriter(new java.io.OutputStreamWriter(out, StandardCharsets.UTF_8));
        w.println("# CarveTrace Reconciliation Report");
        w.println();
        w.println("**Generated:** " + report.generatedAt());
        w.println("**CTP File:** " + report.ctpFile());
        w.println(
                "**Source:** "
                        + report.source().connection()
                        + (report.source().table().isEmpty()
                                ? ""
                                : " (table: " + report.source().table() + ")"));
        w.println();
        w.println("## Summary");
        w.println();
        w.println("| Metric | Count |");
        w.println("|--------|-------|");
        var s = report.summary();
        w.println("| Events in CTP | " + s.eventsInCtp() + " |");
        w.println("| Rows in source | " + s.rowsInSource() + " |");
        w.println("| Matched | " + s.matched() + " |");
        w.println("| Missing proof | " + s.missingProofCount() + " |");
        w.println("| Extra in CTP | " + s.extraInCtpCount() + " |");
        w.println("| **Tampering detected** | **" + s.tamperingCount() + "** |");
        w.println("| Time anomalies | " + s.timeAnomaliesCount() + " |");
        w.println("| PII verification | " + s.piiVerification() + " |");
        w.println();
        w.println("## Verdict");
        w.println();
        if (report.exitCode() == 0) {
            w.println("**RECONCILIATION PASSED** — no issues detected.");
        } else if (report.exitCode() == 1) {
            w.println(
                    "**RECONCILIATION PASSED WITH GAPS** — no tampering, but gaps require investigation.");
        } else if (report.exitCode() == 2) {
            w.println("**TAMPERING DETECTED** — investigate immediately.");
        } else {
            w.println("**RECONCILIATION ERROR** — see message: " + report.verdict());
        }
        w.println();
        if (!report.missingProof().isEmpty()) {
            w.println("## Missing Proof (in source, not in CTP)");
            w.println();
            for (var m : report.missingProof()) {
                w.println("### " + m.txId());
                m.sourceData().forEach((k, v) -> w.println("- **" + k + ":** " + v));
                w.println();
            }
        }
        if (!report.extraInCtp().isEmpty()) {
            w.println("## Extra in CTP (in CTP, not in source)");
            w.println();
            for (var e : report.extraInCtp()) {
                w.println("### " + e.txId());
                w.println("- **HLC:** " + e.hlc());
                w.println();
            }
        }
        if (!report.tamperingDetected().isEmpty()) {
            w.println("## Tampering Detected");
            w.println();
            w.println("| Tx ID | Column | CTP Value | Source Value | PII |");
            w.println("|-------|--------|-----------|--------------|-----|");
            for (var t : report.tamperingDetected()) {
                w.println(
                        "| "
                                + t.txId()
                                + " | "
                                + t.column()
                                + " | "
                                + t.ctpValue()
                                + " | "
                                + t.sourceValue()
                                + " | "
                                + (t.piiField() ? "yes" : "no")
                                + " |");
            }
            w.println();
        }
        if (!report.timeAnomalies().isEmpty()) {
            w.println("## Time Anomalies");
            w.println();
            for (var a : report.timeAnomalies()) {
                w.println(
                        "- **"
                                + a.txId()
                                + "** : HLC "
                                + a.ctpHlc()
                                + " vs source "
                                + a.sourceTimestamp()
                                + " (delta: "
                                + a.deltaMillis()
                                + "ms)");
            }
            w.println();
        }
        w.flush();
    }
}

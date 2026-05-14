/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Reconciliation report record — serialized to JSON or Markdown by the configured renderer.
 *
 * @param generatedAt              UTC timestamp at which the reconciliation ran
 * @param ctpFile                  Path of the analyzed .ctp file (as string)
 * @param source                   Descriptor of the external source (type + connection + table)
 * @param summary                  Aggregate counters
 * @param missingProof             Records present in source but absent from .ctp
 * @param extraInCtp               Events present in .ctp but absent from source
 * @param tamperingDetected        Field-level value mismatches (potential tampering)
 * @param timeAnomalies            HLC-vs-source-timestamp deltas outside tolerance
 * @param verdict                  Human-readable verdict string
 * @param exitCode                 CLI exit code (0/1/2/3 per RECONCILE.SHIP spec)
 */
public record ReconcileReport(
        String carvetraceReconcileVersion,
        Instant generatedAt,
        String ctpFile,
        SourceDescriptor source,
        Summary summary,
        List<MissingProofEntry> missingProof,
        List<ExtraInCtpEntry> extraInCtp,
        List<TamperingEntry> tamperingDetected,
        List<TimeAnomalyEntry> timeAnomalies,
        String verdict,
        int exitCode) {

    public record SourceDescriptor(String type, String connection, String table) {}

    public record Summary(
            int eventsInCtp,
            int rowsInSource,
            int matched,
            int missingProofCount,
            int extraInCtpCount,
            int tamperingCount,
            int timeAnomaliesCount,
            String piiVerification) {}

    public record MissingProofEntry(String txId, Map<String, Object> sourceData) {}

    public record ExtraInCtpEntry(String txId, Map<String, Object> ctpPayload, Instant hlc) {}

    public record TamperingEntry(
            String txId,
            String column,
            String ctpValue,
            String sourceValue,
            boolean piiField) {}

    public record TimeAnomalyEntry(
            String txId,
            Instant ctpHlc,
            Instant sourceTimestamp,
            long deltaMillis) {}
}

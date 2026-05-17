/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Parsed CLI flags for {@code carvetrace reconcile}. Immutable.
 *
 * <p>Two read modes for the carve side :
 *
 * <ul>
 *   <li>{@code ctpFile} — v0.1 back-compat path : reads a JSON-array .ctp file (as produced by
 *       tests + the v0.1 sample-batch-migration writer).
 *   <li>{@code carveData} — v0.1.1 production path : reads straight from the producer's RocksDB
 *       envelope log at {@code carveData/envelopes/}.
 * </ul>
 *
 * <p>Exactly one of {@code ctpFile} / {@code carveData} must be present.
 */
public record ReconcileOptions(
        Optional<Path> ctpFile,
        Optional<Path> carveData,
        Optional<String> producerId,
        Optional<Integer> shardId,
        Optional<Path> publicKey,
        Optional<Instant> since,
        Optional<Instant> until,
        boolean readOnly,
        String source,
        String sourceType,
        Optional<String> table,
        Optional<String> sourceUser,
        Optional<String> sourcePassword,
        String txIdColumn,
        List<String> compareColumns,
        List<String> piiColumns,
        Optional<Path> piiKeyFile,
        Optional<String> piiKeyEnv,
        Duration timeTolerance,
        String timeColumn,
        Optional<Path> output,
        String format,
        Optional<Path> outputReport,
        String reportFormat,
        Optional<Path> signingKey,
        Optional<Path> tsaAnchorsDir,
        boolean verbose,
        // USER.REPORT.UPGRADE.V2 Phase 1 — populated through to
        // CanonicalReportFromReconcileAdapter so v0.1.2 reconcile reports also carry the
        // business-identifier fields. Empty defaults preserve byte-identity for v0.1.1 callers.
        String producerDisplayName,
        String sourceName) {

    public ReconcileOptions {
        compareColumns = List.copyOf(compareColumns);
        piiColumns = List.copyOf(piiColumns);
        if (producerDisplayName == null) producerDisplayName = "";
        if (sourceName == null) sourceName = "";
    }

    /**
     * Backward-compat constructor for callers that pre-date USER.REPORT.UPGRADE.V2 Phase 1.
     * Delegates with empty producerDisplayName + sourceName so byte-identical v0.1.1-shaped reports
     * are produced.
     */
    public ReconcileOptions(
            Optional<Path> ctpFile,
            Optional<Path> carveData,
            Optional<String> producerId,
            Optional<Integer> shardId,
            Optional<Path> publicKey,
            Optional<Instant> since,
            Optional<Instant> until,
            boolean readOnly,
            String source,
            String sourceType,
            Optional<String> table,
            Optional<String> sourceUser,
            Optional<String> sourcePassword,
            String txIdColumn,
            List<String> compareColumns,
            List<String> piiColumns,
            Optional<Path> piiKeyFile,
            Optional<String> piiKeyEnv,
            Duration timeTolerance,
            String timeColumn,
            Optional<Path> output,
            String format,
            Optional<Path> outputReport,
            String reportFormat,
            Optional<Path> signingKey,
            Optional<Path> tsaAnchorsDir,
            boolean verbose) {
        this(
                ctpFile,
                carveData,
                producerId,
                shardId,
                publicKey,
                since,
                until,
                readOnly,
                source,
                sourceType,
                table,
                sourceUser,
                sourcePassword,
                txIdColumn,
                compareColumns,
                piiColumns,
                piiKeyFile,
                piiKeyEnv,
                timeTolerance,
                timeColumn,
                output,
                format,
                outputReport,
                reportFormat,
                signingKey,
                tsaAnchorsDir,
                verbose,
                "",
                "");
    }

    public boolean hasPiiColumns() {
        return !piiColumns.isEmpty();
    }

    public boolean usesRocksDbDirect() {
        return carveData.isPresent();
    }
}

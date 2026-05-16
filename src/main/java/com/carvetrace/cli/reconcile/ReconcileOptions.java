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
        boolean verbose) {

    public ReconcileOptions {
        compareColumns = List.copyOf(compareColumns);
        piiColumns = List.copyOf(piiColumns);
    }

    public boolean hasPiiColumns() {
        return !piiColumns.isEmpty();
    }

    public boolean usesRocksDbDirect() {
        return carveData.isPresent();
    }
}

/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * Parsed CLI flags for {@code carvetrace reconcile}. Immutable.
 */
public record ReconcileOptions(
        Path ctpFile,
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
        boolean verbose) {

    public ReconcileOptions {
        compareColumns = List.copyOf(compareColumns);
        piiColumns = List.copyOf(piiColumns);
    }

    public boolean hasPiiColumns() {
        return !piiColumns.isEmpty();
    }
}

/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile.source;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * One row / object from an external source-of-truth.
 *
 * @param txId      Transaction identifier (matches the corresponding field on .ctp events)
 * @param values    Field-value map. Values may be {@link String}, {@link Number}, {@link Boolean},
 *                  or {@code null} (preserved). Type coercion is the comparison-engine's
 *                  responsibility.
 * @param timestamp Optional row timestamp ; used for time-anomaly detection.
 */
public record SourceRecord(String txId, Map<String, Object> values, Optional<Instant> timestamp) {
    public SourceRecord {
        Objects.requireNonNull(txId, "txId");
        Objects.requireNonNull(values, "values");
        Objects.requireNonNull(timestamp, "timestamp");
        // Defensive copy that preserves null values (Map.copyOf rejects nulls)
        values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }
}

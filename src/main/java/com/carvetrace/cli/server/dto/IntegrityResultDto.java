/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;

/**
 * v0.2.4 chain-integrity check result, returned by {@code /api/v1/integrity/status} and
 * {@code /api/v1/integrity/check}.
 */
@JsonInclude(JsonInclude.Include.ALWAYS)
public record IntegrityResultDto(
        String status,
        Instant lastCheckedAt,
        long eventsChecked,
        long durationMillis,
        long firstDivergenceSeq,
        String divergenceReason) {

    public static IntegrityResultDto pending() {
        return new IntegrityResultDto("PENDING", null, 0, 0, -1, null);
    }
}

/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;
import java.util.Map;

public record ReconcileResultDto(
        String verdict,
        int exitCode,
        long ctpRecordsCount,
        long sourceRecordsCount,
        long matchedCount,
        long anomaliesCount,
        List<AnomalyDto> anomalies,
        Map<String, String> article12Coverage) {

    public record AnomalyDto(
            String type,
            String description,
            String eventHash,
            String txId,
            Map<String, String> details) {}
}

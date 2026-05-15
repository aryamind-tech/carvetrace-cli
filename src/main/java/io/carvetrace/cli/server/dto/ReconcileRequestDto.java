/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

import jakarta.validation.constraints.NotBlank;
import java.util.List;

public record ReconcileRequestDto(
        @NotBlank String sourceType,            // jdbc / csv / json
        String sourceUrl,                       // JDBC URL or file path
        String sourceUser,
        String sourcePassword,
        String table,
        String txIdColumn,
        List<String> compareColumns,
        List<String> piiColumns,
        String sinceIso,
        String untilIso,
        Long timeToleranceSeconds,
        String timeColumn) {}

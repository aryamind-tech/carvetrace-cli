/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

import jakarta.validation.constraints.NotBlank;

public record ReportRequestDto(
        String fromHlcIso,
        String untilHlcIso,
        @NotBlank String format,        // pdf / html / md / json
        Boolean includeArticle12,
        Boolean includeTsaAnchors,
        Boolean signed) {}

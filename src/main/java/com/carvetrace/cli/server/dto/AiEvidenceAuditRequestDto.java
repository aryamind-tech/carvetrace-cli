/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/** F3 — POST /api/v1/audits/article-12 request body. */
public record AiEvidenceAuditRequestDto(
        long fromHlc, long toHlc, List<String> articles, String format, boolean tsaAnchorNow) {}

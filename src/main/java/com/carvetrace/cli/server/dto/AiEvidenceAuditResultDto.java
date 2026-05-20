/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/** F3 — POST /api/v1/audits/article-12 response body. */
public record AiEvidenceAuditResultDto(
        String canonicalHash,
        String reportType,
        String overallStatus,
        int articlesCovered,
        int articlesTotal,
        List<ArticleVerdictDto> articleVerdicts,
        String downloadUrl) {

    public record ArticleVerdictDto(
            String articleReference,
            String verdict,
            String mechanism,
            int eventsCount,
            String recommendation,
            List<String> evidenceEventHashes) {}
}

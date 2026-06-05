/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/**
 * CARVETRACE.LAW_INDEPENDENCE Phase A2 (UI) — lightweight bound-pair feed for the AiDecisions page.
 * Each row pairs an AI inference event with the human-oversight event cryptographically bound to it
 * (when one exists). The pair IS the unit the regulator-facing surface leads with — the report's
 * per-decision dossier in miniature.
 *
 * <p>This is the UNSIGNED preview shape for the dashboard ; the regulator-facing artefact is the
 * signed AI Evidence Coverage report. The two are derived from the same chain pre-pass ({@code
 * computeBindingIndex}) so the dashboard preview always matches what the next signed report will
 * say.
 */
public record RecentDecisionsDto(List<BoundDecision> decisions, long totalInferences) {

    public record BoundDecision(
            /* Inference side — what the AI did. */
            String inferenceEventHash,
            long inferenceChainSeq,
            String inferenceTimestampUtc,
            String modelId,
            String modelVersion,
            String modelArtifactHash,
            String inputBlobHash,
            String governingPolicyHash,
            String decisionOption,
            Double confidence,
            String subjectPseudonym,
            /* Oversight side — who reviewed it. Null when no oversight bound. */
            BoundOversight oversight) {}

    public record BoundOversight(
            String oversightEventHash,
            String oversightTimestampUtc,
            String reviewerId,
            String action,
            String rationale) {}
}

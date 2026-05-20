/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — hero "Oversight Coverage" metric.
 *
 * <p>{@code coverageRate} is the {@link com.carvetrace.protocol.report.proto.OperationalSummary}
 * field of the same name — fraction of inference-class events that have a corresponding oversight
 * event (0.0–1.0). {@code inferenceCount} / {@code oversightCount} are the underlying
 * envelope-level counters so the UI can show "{oversight} oversight events for {inference}
 * decisions" without a follow-up endpoint.
 */
public record DashboardOversightStatsDto(
        long fromHlc,
        long toHlc,
        double coverageRate,
        long inferenceCount,
        long oversightCount,
        long decisionsWithoutOversight) {}

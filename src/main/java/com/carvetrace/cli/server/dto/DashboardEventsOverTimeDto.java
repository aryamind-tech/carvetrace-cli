/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;
import java.util.Map;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — events-per-bucket time-series response.
 *
 * <p>{@code buckets} are ordered chronologically. Each bucket carries the total event count and a
 * per-event-type breakdown (so the UI can render a stacked area chart in a single pass without a
 * follow-up request).
 *
 * <p>{@code bucketSpec} is the requested grouping ({@code "hour" | "day"}) ; {@code fromHlc} and
 * {@code toHlc} are echoed for client-side cache keying.
 */
public record DashboardEventsOverTimeDto(
        String bucketSpec, long fromHlc, long toHlc, List<Bucket> buckets) {

    public record Bucket(
            long bucketStartHlc, long totalCount, Map<String, Long> countsByEventType) {}
}

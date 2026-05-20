/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — donut-chart payload covering both the event-type
 * distribution (full-chain accurate) and the decision-outcome distribution (sample-derived ; same
 * accuracy caveat as the rich report).
 *
 * <p>Bundled into a single endpoint so the two donuts on the dashboard share one chain walk + cache
 * key.
 */
public record DashboardTypeDistributionDto(
        long fromHlc, long toHlc, List<EventTypeSlice> eventTypes, List<OutcomeSlice> outcomes) {

    public record EventTypeSlice(String eventType, long count) {}

    public record OutcomeSlice(String outcome, long count) {}
}

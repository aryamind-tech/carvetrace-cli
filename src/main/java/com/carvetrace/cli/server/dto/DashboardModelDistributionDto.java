/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — top-models bar chart payload.
 *
 * <p>Sample-derived (Phase 2 {@code OperationalSummary.model_distribution} accuracy caveat applies)
 * — the dashboard UI surfaces this with a "from {sampleSize} decoded samples" footnote.
 */
public record DashboardModelDistributionDto(
        long fromHlc, long toHlc, int sampleSize, List<ModelSlice> models) {

    public record ModelSlice(String modelId, String modelVersion, long count) {}
}

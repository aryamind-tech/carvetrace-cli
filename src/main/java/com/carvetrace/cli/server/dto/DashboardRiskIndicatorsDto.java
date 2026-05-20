/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — risk-indicators table payload.
 *
 * <p>Mirrors the {@link com.carvetrace.protocol.report.proto.OperationalSummary.RiskIndicator}
 * shape : type / count / up-to-5 sample event hashes that exemplify the indicator. The UI uses the
 * hashes to drive the drill-down (click → /events/{hash}).
 */
public record DashboardRiskIndicatorsDto(long fromHlc, long toHlc, List<RiskIndicator> indicators) {

    public record RiskIndicator(String type, long count, List<String> sampleEventHashes) {}
}

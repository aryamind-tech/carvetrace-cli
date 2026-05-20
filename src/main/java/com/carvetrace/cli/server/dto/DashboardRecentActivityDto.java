/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — recent-activity feed (chronological last-N events).
 *
 * <p>Lighter than {@link EventSummaryDto} : drops payload preview, parent hash, schema hash — the
 * dashboard list shows time + type + short hash only, drill-down loads the full event.
 */
public record DashboardRecentActivityDto(List<RecentEvent> events) {

    public record RecentEvent(String hash, long seq, long hlc, String eventType) {}
}

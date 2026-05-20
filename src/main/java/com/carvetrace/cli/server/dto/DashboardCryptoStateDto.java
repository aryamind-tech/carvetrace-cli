/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — compact crypto-state panel for the dashboard footer.
 * One endpoint composing chain head + latest TSA anchor + last integrity status, so the dashboard
 * footer doesn't need three round-trips. The full per-aspect endpoints (/chain/status, /anchors,
 * /integrity) remain available for drill-down pages.
 *
 * <p>Each nested record is null when the corresponding underlying state is unavailable (e.g. empty
 * chain → {@code chainHead} null ; no anchors yet → {@code latestAnchor} null) — the UI renders an
 * empty-state placeholder rather than zeros.
 */
public record DashboardCryptoStateDto(
        ChainHead chainHead, LatestAnchor latestAnchor, IntegritySummary integrity) {

    public record ChainHead(long eventCount, long lastHlc, String lastHash) {}

    public record LatestAnchor(
            long anchorTimeHlc, long btcBlockHeight, String tsaProvider, long ageSeconds) {}

    public record IntegritySummary(String status, long eventsChecked, long lastCheckEpochMillis) {}
}

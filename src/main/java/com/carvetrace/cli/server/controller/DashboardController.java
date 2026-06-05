/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.dto.DashboardCryptoStateDto;
import com.carvetrace.cli.server.dto.DashboardEventsOverTimeDto;
import com.carvetrace.cli.server.dto.DashboardModelDistributionDto;
import com.carvetrace.cli.server.dto.DashboardOversightStatsDto;
import com.carvetrace.cli.server.dto.DashboardRecentActivityDto;
import com.carvetrace.cli.server.dto.DashboardRiskIndicatorsDto;
import com.carvetrace.cli.server.dto.DashboardTypeDistributionDto;
import com.carvetrace.cli.server.dto.RecentDecisionsDto;
import com.carvetrace.cli.server.service.DashboardMetricsService;
import com.carvetrace.cli.server.service.RecentDecisionsService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — REST surface for the operational dashboard.
 *
 * <p>Seven read-only endpoints under {@code /api/v1/dashboard/*}, all VIEWER-grade. They source
 * their data from {@link DashboardMetricsService}, which caches a single {@link
 * DashboardMetricsService.DashboardSnapshot} per {@code (fromHlc, toHlc, bucket)} key for 30
 * seconds (operator Q2 decision) — so a dashboard page load that requests all six snapshot-derived
 * endpoints in parallel triggers ONE chain walk.
 *
 * <p>Default time window when caller omits {@code ?from} / {@code ?to} is the last 30 days, kept in
 * sync with the front-end {@code TimeRangeSelector} default. Callers pass HLC epoch-millis ; the
 * dashboard UI handles the {@code 24h / 7d / 30d / 90d / custom} button row → epoch-millis
 * conversion.
 */
@RestController
@RequestMapping("/api/v1/dashboard")
@PreAuthorize("hasRole('VIEWER')")
public class DashboardController {

    private final DashboardMetricsService service;
    private final RecentDecisionsService recentDecisionsService;

    public DashboardController(
            DashboardMetricsService service, RecentDecisionsService recentDecisionsService) {
        this.service = service;
        this.recentDecisionsService = recentDecisionsService;
    }

    /**
     * CARVETRACE.LAW_INDEPENDENCE Phase A2 (UI) — bound inference↔oversight pair feed for the
     * AiDecisions page. The bound pair is the unit the regulator-facing surface leads with.
     */
    @GetMapping("/recent-decisions")
    public RecentDecisionsDto recentDecisions(@RequestParam(defaultValue = "10") int limit) {
        return recentDecisionsService.getRecent(limit);
    }

    @GetMapping("/recent-activity")
    public DashboardRecentActivityDto recentActivity(@RequestParam(defaultValue = "10") int limit) {
        return service.getRecentActivity(limit);
    }

    @GetMapping("/events-over-time")
    public DashboardEventsOverTimeDto eventsOverTime(
            @RequestParam(required = false) Long from,
            @RequestParam(required = false) Long to,
            @RequestParam(defaultValue = "day") String bucket) {
        long[] window = resolveWindow(from, to);
        return service.getEventsOverTime(window[0], window[1], bucket);
    }

    @GetMapping("/type-distribution")
    public DashboardTypeDistributionDto typeDistribution(
            @RequestParam(required = false) Long from, @RequestParam(required = false) Long to) {
        long[] window = resolveWindow(from, to);
        return service.getTypeDistribution(window[0], window[1]);
    }

    @GetMapping("/model-distribution")
    public DashboardModelDistributionDto modelDistribution(
            @RequestParam(required = false) Long from, @RequestParam(required = false) Long to) {
        long[] window = resolveWindow(from, to);
        return service.getModelDistribution(window[0], window[1]);
    }

    @GetMapping("/oversight-stats")
    public DashboardOversightStatsDto oversightStats(
            @RequestParam(required = false) Long from, @RequestParam(required = false) Long to) {
        long[] window = resolveWindow(from, to);
        return service.getOversightStats(window[0], window[1]);
    }

    @GetMapping("/risk-indicators")
    public DashboardRiskIndicatorsDto riskIndicators(
            @RequestParam(required = false) Long from, @RequestParam(required = false) Long to) {
        long[] window = resolveWindow(from, to);
        return service.getRiskIndicators(window[0], window[1]);
    }

    @GetMapping("/crypto-state")
    public DashboardCryptoStateDto cryptoState() {
        return service.getCryptoState();
    }

    /**
     * Defaults : last 30 days ending now. Symmetric to the front-end {@code TimeRangeSelector}
     * default so the UI doesn't have to round-trip the resolution.
     */
    private static long[] resolveWindow(Long from, Long to) {
        long now = System.currentTimeMillis();
        long toHlc = to == null ? now : to;
        long fromHlc = from == null ? toHlc - DashboardMetricsService.DEFAULT_WINDOW_MILLIS : from;
        return new long[] {fromHlc, toHlc};
    }
}

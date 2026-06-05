/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.dto.DashboardCryptoStateDto;
import com.carvetrace.cli.server.dto.DashboardEventsOverTimeDto;
import com.carvetrace.cli.server.dto.DashboardModelDistributionDto;
import com.carvetrace.cli.server.dto.DashboardOversightStatsDto;
import com.carvetrace.cli.server.dto.DashboardRecentActivityDto;
import com.carvetrace.cli.server.dto.DashboardRiskIndicatorsDto;
import com.carvetrace.cli.server.dto.DashboardTypeDistributionDto;
import com.carvetrace.cli.server.service.DashboardMetricsService;
import com.carvetrace.cli.server.service.RecentDecisionsService;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = DashboardController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class DashboardControllerTest {

    @Autowired MockMvc mvc;
    @MockBean DashboardMetricsService service;
    @MockBean RecentDecisionsService recentDecisionsService;

    @Test
    void GET_recent_activity_returns_list() throws Exception {
        when(service.getRecentActivity(anyInt()))
                .thenReturn(
                        new DashboardRecentActivityDto(
                                List.of(
                                        new DashboardRecentActivityDto.RecentEvent(
                                                "h1", 0L, 100L, "evt-type"))));
        mvc.perform(get("/api/v1/dashboard/recent-activity?limit=5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events[0].hash").value("h1"))
                .andExpect(jsonPath("$.events[0].eventType").value("evt-type"));
    }

    @Test
    void GET_events_over_time_returns_buckets() throws Exception {
        when(service.getEventsOverTime(anyLong(), anyLong(), anyString()))
                .thenReturn(
                        new DashboardEventsOverTimeDto(
                                "day",
                                0L,
                                1_000L,
                                List.of(
                                        new DashboardEventsOverTimeDto.Bucket(
                                                0L, 3L, Map.of("type-a", 3L)))));
        mvc.perform(get("/api/v1/dashboard/events-over-time?from=0&to=1000&bucket=day"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bucketSpec").value("day"))
                .andExpect(jsonPath("$.buckets[0].totalCount").value(3));
    }

    @Test
    void GET_events_over_time_with_default_window_when_params_omitted() throws Exception {
        when(service.getEventsOverTime(anyLong(), anyLong(), anyString()))
                .thenReturn(new DashboardEventsOverTimeDto("day", 0L, 1L, List.of()));
        mvc.perform(get("/api/v1/dashboard/events-over-time")).andExpect(status().isOk());
    }

    @Test
    void GET_type_distribution_returns_event_types_and_outcomes() throws Exception {
        when(service.getTypeDistribution(anyLong(), anyLong()))
                .thenReturn(
                        new DashboardTypeDistributionDto(
                                0L,
                                1L,
                                List.of(new DashboardTypeDistributionDto.EventTypeSlice("t-a", 5L)),
                                List.of(
                                        new DashboardTypeDistributionDto.OutcomeSlice(
                                                "approved", 2L))));
        mvc.perform(get("/api/v1/dashboard/type-distribution"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.eventTypes[0].count").value(5))
                .andExpect(jsonPath("$.outcomes[0].outcome").value("approved"));
    }

    @Test
    void GET_model_distribution_returns_models_with_sample_size() throws Exception {
        when(service.getModelDistribution(anyLong(), anyLong()))
                .thenReturn(
                        new DashboardModelDistributionDto(
                                0L,
                                1L,
                                20,
                                List.of(
                                        new DashboardModelDistributionDto.ModelSlice(
                                                "m-x", "v1", 7L))));
        mvc.perform(get("/api/v1/dashboard/model-distribution"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sampleSize").value(20))
                .andExpect(jsonPath("$.models[0].modelId").value("m-x"));
    }

    @Test
    void GET_oversight_stats_returns_coverage_rate_and_counts() throws Exception {
        when(service.getOversightStats(anyLong(), anyLong()))
                .thenReturn(new DashboardOversightStatsDto(0L, 1L, 0.75, 100L, 75L, 25L));
        mvc.perform(get("/api/v1/dashboard/oversight-stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.coverageRate").value(0.75))
                .andExpect(jsonPath("$.inferenceCount").value(100))
                .andExpect(jsonPath("$.decisionsWithoutOversight").value(25));
    }

    @Test
    void GET_risk_indicators_returns_indicator_list_with_sample_hashes() throws Exception {
        when(service.getRiskIndicators(anyLong(), anyLong()))
                .thenReturn(
                        new DashboardRiskIndicatorsDto(
                                0L,
                                1L,
                                List.of(
                                        new DashboardRiskIndicatorsDto.RiskIndicator(
                                                "decisions_without_oversight",
                                                3L,
                                                List.of("h1", "h2")))));
        mvc.perform(get("/api/v1/dashboard/risk-indicators"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.indicators[0].type").value("decisions_without_oversight"))
                .andExpect(jsonPath("$.indicators[0].sampleEventHashes[1]").value("h2"));
    }

    @Test
    void GET_crypto_state_returns_composed_panel() throws Exception {
        when(service.getCryptoState())
                .thenReturn(
                        new DashboardCryptoStateDto(
                                new DashboardCryptoStateDto.ChainHead(42L, 100L, "head-hex"),
                                new DashboardCryptoStateDto.LatestAnchor(99L, 800_000L, "tsa", 5L),
                                new DashboardCryptoStateDto.IntegritySummary("PASS", 42L, 200L)));
        mvc.perform(get("/api/v1/dashboard/crypto-state"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chainHead.eventCount").value(42))
                .andExpect(jsonPath("$.latestAnchor.btcBlockHeight").value(800000))
                .andExpect(jsonPath("$.integrity.status").value("PASS"));
    }
}
